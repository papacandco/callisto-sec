// Package agent is the callisto-sec loop: long-poll secd, verify each
// signed command, refuse what the local deny list or the limits forbid,
// apply the rest to table inet callisto_sec, persist, then report.
//
// The server can only remove blocks through reconciliation; it adds one
// only through a signed command. A 401 never purges anything. A 410
// {"error":"revoked"} removes the credential and the state and stops the
// agent, but keeps the applied blocks until their signed TTL ends.
package agent

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"os"
	"time"

	"github.com/google/uuid"

	"github.com/papacandco/callisto-sec/internal/client"
	"github.com/papacandco/callisto-sec/internal/config"
	"github.com/papacandco/callisto-sec/internal/denylist"
	"github.com/papacandco/callisto-sec/internal/nft"
	"github.com/papacandco/callisto-sec/internal/state"
	"github.com/papacandco/callisto-sec/internal/verify"
)

// Cycle periods.
const (
	TableEvery        = 30 * time.Second
	ReconcileEvery    = 15 * time.Minute
	ResolveEvery      = time.Hour
	DefaultErrorPause = 10 * time.Second
)

// MaxPerClaim is the most commands handled from one claim: the gateway's
// own maximum (LIMIT 10 in callisto-logs' claim query), and never more than
// 50. A response carrying more is misbehaving: the excess is ignored (not
// decided, not reported; secd redelivers it after the lease) and counted in
// the log.
const MaxPerClaim = 10

// Result exit codes.
const (
	ExitApplied  = 0
	ExitRejected = 1
	ExitError    = 2
)

// Outputs that are not verify refusals.
const (
	OutApplied           = "applied"
	OutNoop              = "noop"
	OutDisabled          = "rejected:disabled"
	OutLimit             = "rejected:limit"
	OutWrongOrganization = "rejected:wrong_organization"
	OutDenylistPrefix    = "rejected:denylist:"
	OutNftError          = "error:nft"
)

// ErrExitRevoked: the host was revoked; main exits with 78 so systemd does
// not restart it.
var ErrExitRevoked = errors.New("agent: host revoked, credential and state removed")

// ErrNoOrganization: the credential carries no organization; re-enroll.
var ErrNoOrganization = errors.New("agent: no organization pinned at enrolment; run `callisto-sec enroll` again")

// Agent is one running agent.
type Agent struct {
	API                                     client.API
	FW                                      nft.Firewall
	StatePath, CredentialPath, DisabledPath string
	Cfg                                     config.Config
	HostID                                  uuid.UUID
	// OrganizationID is the organization from the enroll response (credential
	// file), pinned at enrolment. Required: the agent does not start without
	// it, and it is never taken from a command.
	OrganizationID uuid.UUID
	Now            func() time.Time
	Logger         *slog.Logger
	Sources        denylist.Sources
	// Resolve returns the current addresses of the endpoint; nil uses DNS.
	Resolve func(ctx context.Context) ([]netip.Addr, error)
	// ErrorPause is the wait after a failed claim; 0 means DefaultErrorPause.
	ErrorPause time.Duration
	// Sleep waits d or until ctx ends; nil uses a timer. Jitter returns a
	// random extra in [0, max); nil uses math/rand. Both exist for the tests.
	Sleep  func(ctx context.Context, d time.Duration)
	Jitter func(max time.Duration) time.Duration

	st                                    state.State
	recent                                []time.Time
	lastTable, lastReconcile, lastResolve time.Time
	saves                                 int // state writes, for the tests

	// Claim pacing (see paceAfter); errPause is the wait after a failed claim.
	pause, errPause, backoff time.Duration
	immediate                int
	lastPaceLog              time.Time
}

// Claim pacing: a claim that comes back in less than MinClaimInterval with
// no command (a gateway answering at once, broken or rogue) is followed by
// a pause of at least MinClaimInterval plus jitter, doubling on each such
// answer up to MaxClaimBackoff. A claim that waited (a real long poll) or
// that carried a command resets it. The matching log line is written at
// most once per PaceLogEvery, with the number of immediate answers since.
const (
	MinClaimInterval = time.Second
	MaxClaimBackoff  = 30 * time.Second
	PaceLogEvery     = time.Minute
	// MaxRetryAfter caps the wait a 429's Retry-After can impose.
	MaxRetryAfter = time.Minute
)

func (a *Agent) defaults() {
	if a.Now == nil {
		a.Now = time.Now
	}
	if a.Logger == nil {
		a.Logger = slog.Default()
	}
	if a.ErrorPause == 0 {
		a.ErrorPause = DefaultErrorPause
	}
	if a.Resolve == nil {
		a.Resolve = a.resolveDNS
	}
	if a.Sources.Nft == nil && a.FW != nil {
		a.Sources.Nft = a.FW
	}
	if a.Sleep == nil {
		a.Sleep = sleepCtx
	}
	if a.Jitter == nil {
		a.Jitter = func(max time.Duration) time.Duration {
			if max <= 0 {
				return 0
			}
			return rand.N(max)
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// paceAfter returns the pause before the next claim, given how long the
// last successful claim took and how many commands it carried.
func (a *Agent) paceAfter(took time.Duration, commands int) time.Duration {
	if commands > 0 || took >= MinClaimInterval {
		a.backoff = 0
		return 0
	}
	if a.backoff == 0 {
		a.backoff = MinClaimInterval
	} else {
		a.backoff = min(2*a.backoff, MaxClaimBackoff)
	}
	a.immediate++
	if now := a.Now(); a.lastPaceLog.IsZero() || now.Sub(a.lastPaceLog) >= PaceLogEvery {
		a.Logger.Warn("gateway answered at once with no command; pacing claims",
			"error_class", "claim_immediate", "immediate_claims", a.immediate, "pause", a.backoff.String())
		a.immediate = 0
		a.lastPaceLog = now
	}
	return min(a.backoff+a.Jitter(a.backoff/4), MaxClaimBackoff)
}

// Run starts the agent and loops until ctx ends (nil) or the host is
// revoked (ErrExitRevoked).
func (a *Agent) Run(ctx context.Context) error {
	a.defaults()
	if err := a.start(ctx); err != nil {
		if errors.Is(err, errDrain) {
			return a.drain(ctx)
		}
		return err
	}
	for ctx.Err() == nil {
		err := a.cycle(ctx)
		if errors.Is(err, errDrain) {
			return a.drain(ctx)
		}
		if errors.Is(err, ErrExitRevoked) {
			return err
		}
		if ctx.Err() != nil {
			break
		}
		switch {
		case err != nil:
			a.Sleep(ctx, a.errPause)
		case a.pause > 0:
			a.Sleep(ctx, a.pause)
		}
	}
	return nil
}

// start loads the state, resolves the endpoint, rebuilds the table and
// reconciles once.
func (a *Agent) start(ctx context.Context) error {
	a.defaults()
	if a.OrganizationID == uuid.Nil {
		return ErrNoOrganization
	}
	st, err := state.Load(a.StatePath)
	if err != nil {
		a.Logger.Warn("state file unreadable, starting from an empty state", "error_class", "state_corrupt")
	}
	if st.HostID != a.HostID {
		if st.HostID != uuid.Nil {
			a.Logger.Warn("state file belongs to another host identity, starting from an empty state")
		}
		st = state.New(a.HostID)
	}
	// The enroll response is the authority on the organization.
	if st.OrganizationID != uuid.Nil && st.OrganizationID != a.OrganizationID {
		a.Logger.Warn("state file pinned to another organization than the enrollment, starting from an empty state")
		st = state.New(a.HostID)
	}
	st.OrganizationID = a.OrganizationID
	a.st = st
	a.emptyTable()
	now := a.Now()
	a.resolve(ctx)
	a.lastResolve = now
	if err := a.reconcile(ctx); err != nil {
		return err
	}
	a.lastReconcile, a.lastTable = now, now
	return nil
}

// cycle runs the periodic duties that are due, then one claim.
func (a *Agent) cycle(ctx context.Context) error {
	a.pause, a.errPause = 0, a.ErrorPause
	now := a.Now()
	if a.prune(now) {
		_ = a.save()
	}
	if now.Sub(a.lastResolve) >= ResolveEvery {
		a.resolve(ctx)
		a.lastResolve = now
	}
	if now.Sub(a.lastReconcile) >= ReconcileEvery {
		if err := a.reconcile(ctx); err != nil {
			return err
		}
		a.lastReconcile, a.lastTable = now, now
	} else if now.Sub(a.lastTable) >= TableEvery {
		a.checkTable(false)
		a.lastTable = now
	}

	agentState := "active"
	if a.disabled() {
		agentState = "disabled"
	}
	claimStart := a.Now()
	cmds, err := a.API.Claim(ctx, agentState)
	took := a.Now().Sub(claimStart)
	var limited *client.RateLimitedError
	switch {
	case errors.Is(err, client.ErrRevoked):
		return a.purge()
	case errors.Is(err, client.ErrUnauthorized):
		a.Logger.Warn("gateway refused the host credential; keeping every block in place", "error_class", "unauthorized")
		return err
	case errors.As(err, &limited):
		// Honour Retry-After, within [MinClaimInterval, MaxRetryAfter] (a
		// "0" must not become a hot loop); without one, the error pause.
		if limited.HasRetryAfter {
			a.errPause = min(max(limited.RetryAfter, MinClaimInterval), MaxRetryAfter)
		}
		if ctx.Err() == nil {
			a.Logger.Warn("gateway asked to slow down", "error_class", "rate_limited", "pause", a.errPause.String())
		}
		return err
	case err != nil:
		if ctx.Err() == nil {
			a.Logger.Warn("gateway unreachable", "error_class", "unavailable")
		}
		return err
	}
	if len(cmds) > MaxPerClaim {
		a.Logger.Warn("claim carried more commands than the gateway may send; the excess is ignored",
			"error_class", "claim_overflow", "ignored", len(cmds)-MaxPerClaim)
		cmds = cmds[:MaxPerClaim]
	}
	verifiedNew := 0
	if len(cmds) > 0 {
		n, err := a.processClaim(ctx, cmds)
		if err != nil {
			return err
		}
		verifiedNew = n
	}
	// Only a real long poll or a newly verified command resets the pacing:
	// junk that fails verification, or a redelivery of an already journaled
	// command, counts as an immediate empty answer.
	a.pause = a.paceAfter(took, verifiedNew)
	if a.prune(a.Now()) {
		_ = a.save()
	}
	return nil
}

// prune drops from the state what is over. On a firewall without kernel
// timeouts (pf, WFP) it also removes each address no live order holds any
// more: the agent is then the only thing that ends a block. It reports
// whether the state changed.
func (a *Agent) prune(now time.Time) bool {
	before := len(a.st.Blocks) + len(a.st.Seen)
	var held map[netip.Addr]bool
	if !a.FW.KernelExpiry() {
		held = a.heldIPs()
	}
	a.st.Prune(now)
	if held != nil {
		still := a.heldIPs()
		for ip := range held {
			if still[ip] {
				continue
			}
			if _, err := a.FW.Unblock(ip); err != nil {
				a.Logger.Error("firewall unblock of an expired address failed", "error_class", "nft")
			}
		}
	}
	return len(a.st.Blocks)+len(a.st.Seen) != before
}

func (a *Agent) heldIPs() map[netip.Addr]bool {
	held := make(map[netip.Addr]bool, len(a.st.Blocks))
	for _, b := range a.st.Blocks {
		held[b.IP] = true
	}
	return held
}

// emptyTable starts a firewall without kernel timeouts from nothing: what a
// previous run left in it (its table survives the process until a reboot)
// may have expired since. reapply then puts back the live blocks. Never on
// nftables, whose elements expire on their own, nor when disabled.
func (a *Agent) emptyTable() {
	if a.FW.KernelExpiry() || a.disabled() {
		return
	}
	if err := a.FW.Delete(); err != nil {
		a.Logger.Error("firewall table could not be emptied at start", "error_class", "nft")
	}
	if err := a.FW.Ensure(); err != nil {
		a.Logger.Error("firewall table creation failed", "error_class", "nft")
	}
}

// processClaim handles the commands of one claim. A redelivered command
// reports its stored outcome. A new one is decided; its outcome enters the
// replay journal (Seen) only when its signature verified and its command_id
// is the claimed id, so junk delivered under the id of a real pending
// command cannot pre-empt it: an unverified command is refused again each
// time it comes. The journal is written once for the whole claim (one
// fsync batch), before any result of a journaled command is reported, then
// once more if the gateway confirmed blocks. It returns how many commands
// were newly decided after passing verification (they reset the pacing).
func (a *Agent) processClaim(ctx context.Context, cmds []client.Claimed) (verifiedNew int, err error) {
	env := denylist.Snapshot(a.Sources)
	outcomes := make([]state.Seen, len(cmds))
	journaled := false
	for i, c := range cmds {
		if o, seen := a.st.Seen[c.ID]; seen {
			outcomes[i] = o
			continue
		}
		o, verified := a.decide(c, env)
		outcomes[i] = o
		if verified {
			a.st.Seen[c.ID] = o
			journaled = true
			verifiedNew++
		}
		a.Logger.Info("command", "command_id", c.ID.String(), "status", o.Status, "output", o.Output, "verified", verified)
	}
	persisted := !journaled || a.save() == nil
	confirmed := false
	for i, c := range cmds {
		if _, inJournal := a.st.Seen[c.ID]; inJournal && !persisted {
			continue // never report what is not persisted; the redelivery reports it
		}
		o := outcomes[i]
		err := a.API.Result(ctx, c.ID, c.ClaimToken, o.Status, o.ExitCode, o.Output)
		switch {
		case err == nil:
			if b, ok := a.st.Blocks[c.ID]; ok && !b.Reported {
				b.Reported = true
				a.st.Blocks[c.ID] = b
				confirmed = true
			}
		case errors.Is(err, client.ErrRevoked):
			return verifiedNew, a.purge()
		default:
			a.Logger.Warn("result not delivered; it will be reported again on redelivery", "command_id", c.ID.String(), "error_class", errClass(err))
		}
	}
	if confirmed {
		_ = a.save()
	}
	return verifiedNew, nil
}

func failed(output string, code int, until time.Time) state.Seen {
	return state.Seen{Until: until, Status: "failed", ExitCode: code, Output: output}
}

// decide applies the rules in order: disabled, signature and bounds,
// command id, organization, deny list, limits, then nftables. verified
// reports whether the command is authentic and addressed under its own id,
// the condition for entering the replay journal.
func (a *Agent) decide(c client.Claimed, env denylist.Env) (outcome state.Seen, verified bool) {
	now := a.Now()
	provisional := now.Add(verify.CommandLifetime)
	cmd, refusal := verify.Verify(c.Payload, c.Signature, c.SigningKeyID, a.HostID, now)
	verified = refusal == "" && cmd.CommandID == c.ID
	if a.disabled() {
		until := provisional
		if verified {
			until = cmd.ExpiresAt
		}
		return failed(OutDisabled, ExitRejected, until), verified
	}
	if refusal != "" {
		return failed(string(refusal), ExitRejected, provisional), false
	}
	if cmd.CommandID != c.ID {
		return failed(string(verify.RefusedPayload), ExitRejected, provisional), false
	}
	return a.apply(c, cmd, env, now), true
}

// apply decides a verified command: organization, deny list, limits, then
// nftables.
func (a *Agent) apply(c client.Claimed, cmd verify.Command, env denylist.Env, now time.Time) state.Seen {
	until := cmd.ExpiresAt
	if cmd.OrganizationID != a.OrganizationID {
		return failed(OutWrongOrganization, ExitRejected, until)
	}

	switch cmd.Action {
	case verify.ActionBlock:
		if reason, ok := denylist.Check(cmd.IP, env); !ok {
			return failed(OutDenylistPrefix+reason, ExitRejected, until)
		}
		if !a.allowRate(now) || a.activeCount(now, cmd.IP) >= a.Cfg.MaxActive {
			return failed(OutLimit, ExitRejected, until)
		}
		blockUntil := now.Add(time.Duration(cmd.TTLSeconds) * time.Second)
		effective := blockUntil
		if u := a.ipUntil(cmd.IP, now); u.After(effective) {
			effective = u // another live command holds this address longer
		}
		if err := a.block(cmd.IP, effective.Sub(now)); err != nil {
			a.Logger.Error("nftables block failed", "command_id", c.ID.String(), "error_class", "nft")
			return failed(OutNftError, ExitError, until)
		}
		a.st.Blocks[cmd.CommandID] = state.Block{IP: cmd.IP, Until: blockUntil, Payload: c.Payload, Signature: c.Signature, Kid: c.SigningKeyID}
		return state.Seen{Until: until, Status: "succeeded", ExitCode: ExitApplied, Output: OutApplied}
	case verify.ActionUnblock:
		removed, err := a.FW.Unblock(cmd.IP)
		if err != nil {
			a.Logger.Error("nftables unblock failed", "command_id", c.ID.String(), "error_class", "nft")
			return failed(OutNftError, ExitError, until)
		}
		for id, b := range a.st.Blocks {
			if b.IP == cmd.IP {
				delete(a.st.Blocks, id)
			}
		}
		out := OutNoop
		if removed {
			out = OutApplied
		}
		return state.Seen{Until: until, Status: "succeeded", ExitCode: ExitApplied, Output: out}
	}
	return failed(string(verify.RefusedPayload), ExitRejected, until)
}

// allowRate admits at most Cfg.MaxPerMinute new block commands per minute.
func (a *Agent) allowRate(now time.Time) bool {
	kept := a.recent[:0]
	for _, t := range a.recent {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	a.recent = kept
	if len(a.recent) >= a.Cfg.MaxPerMinute {
		return false
	}
	a.recent = append(a.recent, now)
	return true
}

// activeCount counts the distinct live addresses other than ip.
func (a *Agent) activeCount(now time.Time, ip netip.Addr) int {
	ips := map[netip.Addr]bool{}
	for _, b := range a.st.Blocks {
		if b.IP != ip && b.Until.After(now) {
			ips[b.IP] = true
		}
	}
	return len(ips)
}

// ipUntil is the latest deadline of the live blocks of ip.
func (a *Agent) ipUntil(ip netip.Addr, now time.Time) time.Time {
	var u time.Time
	for _, b := range a.st.Blocks {
		if b.IP == ip && b.Until.After(now) && b.Until.After(u) {
			u = b.Until
		}
	}
	return u
}

func ttlOf(d time.Duration) time.Duration {
	if r := d % time.Second; r != 0 {
		d += time.Second - r
	}
	if d < time.Second {
		d = time.Second
	}
	return d
}

// block applies one element, rebuilding the table first if it vanished.
func (a *Agent) block(ip netip.Addr, d time.Duration) error {
	err := a.FW.Block(ip, ttlOf(d))
	if err == nil {
		return nil
	}
	if exists, xerr := a.FW.Exists(); xerr != nil || exists {
		return err
	}
	if err := a.FW.Ensure(); err != nil {
		return err
	}
	a.reapply()
	return a.FW.Block(ip, ttlOf(d))
}

// checkTable rebuilds the table from state.json when it is missing (a
// `flush ruleset` from a distribution's nftables reload); force reapplies
// every block even when it is present.
func (a *Agent) checkTable(force bool) {
	if a.disabled() {
		return
	}
	exists, err := a.FW.Exists()
	if err != nil {
		a.Logger.Error("nftables check failed", "error_class", "nft")
		return
	}
	if !exists {
		if err := a.FW.Ensure(); err != nil {
			a.Logger.Error("nftables table creation failed", "error_class", "nft")
			return
		}
		if len(a.st.Blocks) > 0 {
			a.Logger.Warn("table inet callisto_sec was missing, rebuilt from the local state")
		}
		a.reapply()
		return
	}
	if force {
		a.reapply()
	}
}

// reapply puts back every live block of the state, each signature checked
// again and each address checked against the deny list of now.
func (a *Agent) reapply() {
	now := a.Now()
	a.prune(now)
	env := denylist.Snapshot(a.Sources)
	changed := false
	until := map[netip.Addr]time.Time{}
	for id, b := range a.st.Blocks {
		cmd, refusal := verify.VerifySignatureOnly(b.Payload, b.Signature, b.Kid, a.HostID)
		if refusal != "" || cmd.Action != verify.ActionBlock || cmd.IP != b.IP || cmd.CommandID != id ||
			cmd.OrganizationID != a.OrganizationID {
			a.Logger.Warn("dropping a stored block that no longer verifies", "command_id", id.String())
			delete(a.st.Blocks, id)
			changed = true
			continue
		}
		if b.Until.After(until[b.IP]) {
			until[b.IP] = b.Until
		}
	}
	for ip, u := range until {
		if _, ok := denylist.Check(ip, env); !ok {
			// Never keep blocking an address that became vital to the machine.
			_, _ = a.FW.Unblock(ip)
			continue
		}
		if err := a.FW.Block(ip, ttlOf(u.Sub(now))); err != nil {
			a.Logger.Error("nftables reapply failed", "error_class", "nft")
		}
	}
	if changed {
		_ = a.save()
	}
}

// reconcile reapplies locally, then removes the reported blocks the server
// no longer lists. When the server is unreachable or refuses the
// credential, nothing is removed.
func (a *Agent) reconcile(ctx context.Context) error {
	a.checkTable(true)
	ids, err := a.API.Blocks(ctx)
	switch {
	case errors.Is(err, client.ErrRevoked):
		return a.purge()
	case errors.Is(err, client.ErrUnauthorized):
		a.Logger.Warn("gateway refused the host credential; keeping every block in place", "error_class", "unauthorized")
		return nil
	case err != nil:
		a.Logger.Warn("reconciliation skipped, gateway unreachable", "error_class", errClass(err))
		return nil
	}
	active := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		active[id] = true
	}
	dropped := map[netip.Addr]bool{}
	for id, b := range a.st.Blocks {
		if b.Reported && !active[id] {
			delete(a.st.Blocks, id)
			dropped[b.IP] = true
		}
	}
	if len(dropped) == 0 {
		return nil
	}
	for _, b := range a.st.Blocks {
		delete(dropped, b.IP) // still held by another command
	}
	for ip := range dropped {
		if _, err := a.FW.Unblock(ip); err != nil {
			a.Logger.Error("nftables unblock failed", "error_class", "nft")
		}
	}
	_ = a.save()
	return nil
}

// purge is the end of life on 410 revoked: remove the credential and the
// claim state, then stop (exit 78, no restart). The table is kept: a 410 is
// not signed, so it must not lift protection. Every element of block4 and
// block6 carries its own kernel timeout (the sets are created with the
// timeout flag and Ensure refuses a set without it), set from the signed
// TTL (<= 30 days), so the blocks expire on their own with no agent
// running. `callisto-sec uninstall`, run by root, still removes the table.
//
// A firewall without kernel timeouts (pf, WFP) would keep the blocks for
// ever: there the credential goes now, the state stays, and the agent
// drains (errDrain, see drain) instead of stopping.
func (a *Agent) purge() error {
	if !a.FW.KernelExpiry() {
		a.Logger.Warn("host revoked by Callisto: credential removed; applied blocks stay until their signed TTL ends, then the agent stops")
		removeIfPresent(a.Logger, a.CredentialPath)
		_ = a.save()
		return errDrain
	}
	a.Logger.Warn("host revoked by Callisto: removing the credential and the state; applied blocks stay until their signed TTL ends")
	for _, p := range []string{a.CredentialPath, a.StatePath} {
		removeIfPresent(a.Logger, p)
	}
	a.st = state.New(a.HostID)
	return ErrExitRevoked
}

// errDrain: revoked on a firewall without kernel timeouts; Run drains.
var errDrain = errors.New("agent: revoked, draining the applied blocks")

// Drain wait bounds: the next end of a block, never busier than once a
// second nor sleepier than once a minute.
const (
	MinDrainWait = time.Second
	MaxDrainWait = time.Minute
)

// Drain is the start of an agent restarted in the middle of a drain (the
// credential is gone, the state is still there): it trusts only the stored
// blocks whose signature verifies again for the host and organization of
// the state, holds them until their signed end without the gateway, then
// removes the state and returns ErrExitRevoked.
func (a *Agent) Drain(ctx context.Context) error {
	a.defaults()
	st, err := state.Load(a.StatePath)
	if err != nil {
		a.Logger.Warn("state file unreadable while draining, nothing to hold", "error_class", "state_corrupt")
	}
	a.HostID, a.OrganizationID = st.HostID, st.OrganizationID
	a.st = st
	a.emptyTable()
	if !a.disabled() {
		a.reapply()
	}
	return a.drain(ctx)
}

// drain holds the applied blocks of a revoked host until the last signed
// end, removing each address when its last order ends, then removes the
// state and returns ErrExitRevoked (exit 78, no restart). No claim, no
// reconciliation: the credential is gone. Stopped by the service manager
// meanwhile, it returns nil and Drain resumes at the next start.
func (a *Agent) drain(ctx context.Context) error {
	for {
		if a.reenrolled() {
			a.Logger.Info("re-enrolled while draining: restarting with the new identity")
			return ErrReenrolled
		}
		now := a.Now()
		if a.prune(now) {
			_ = a.save()
		}
		if len(a.st.Blocks) == 0 || a.disabled() {
			removeIfPresent(a.Logger, a.StatePath)
			a.Logger.Info("revoked host drained: every block reached its signed end")
			return ErrExitRevoked
		}
		if ctx.Err() != nil {
			return nil
		}
		a.Sleep(ctx, a.drainWait(now))
	}
}

// ErrReenrolled: a credential appeared while draining (callisto-sec enroll
// ran). The state is left to the new identity, which empties the table at
// its start; main exits 1 so the service manager restarts the agent.
var ErrReenrolled = errors.New("agent: re-enrolled while draining")

func (a *Agent) reenrolled() bool {
	_, err := os.Stat(a.CredentialPath)
	return err == nil
}

func (a *Agent) drainWait(now time.Time) time.Duration {
	wait := MaxDrainWait
	for _, b := range a.st.Blocks {
		if d := b.Until.Sub(now); d < wait {
			wait = d
		}
	}
	return min(max(wait, MinDrainWait), MaxDrainWait)
}

func removeIfPresent(logger *slog.Logger, path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		logger.Error("file removal failed", "path", path)
	}
}

func (a *Agent) disabled() bool {
	_, err := os.Stat(a.DisabledPath)
	// Any answer other than "absent" counts as disabled: fail safe.
	return !errors.Is(err, fs.ErrNotExist)
}

func (a *Agent) save() error {
	a.saves++
	if err := a.st.Save(a.StatePath); err != nil {
		a.Logger.Error("state file write failed", "error_class", "state_write")
		return err
	}
	return nil
}

func (a *Agent) resolve(ctx context.Context) {
	addrs, err := a.Resolve(ctx)
	if err != nil {
		a.Logger.Warn("endpoint resolution failed, keeping the previous addresses", "error_class", "dns")
		return
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, ad := range addrs {
		out = append(out, ad.Unmap().WithZone(""))
	}
	a.Sources.Endpoint = out
}

func (a *Agent) resolveDNS(ctx context.Context) ([]netip.Addr, error) {
	u, err := url.Parse(a.Cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
}

func errClass(err error) string {
	switch {
	case errors.Is(err, client.ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, client.ErrConflict):
		return "conflict"
	case errors.Is(err, client.ErrUnavailable):
		return "unavailable"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	}
	return "other"
}
