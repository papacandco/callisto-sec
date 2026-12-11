//go:build devkeys

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/papacandco/callisto-sec/internal/client"
	"github.com/papacandco/callisto-sec/internal/config"
	"github.com/papacandco/callisto-sec/internal/denylist"
	"github.com/papacandco/callisto-sec/internal/state"
	"github.com/papacandco/callisto-sec/internal/verify"
)

var (
	t0      = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	hostID  = uuid.MustParse("33333333-3333-4333-8333-333333333333")
	orgID   = uuid.MustParse("22222222-2222-4222-8222-222222222222")
	otherOr = uuid.MustParse("66666666-6666-4666-8666-666666666666")
	target  = netip.MustParseAddr("203.0.113.7")
)

// testKey is the public test key's private half, read from the shared
// vectors (seed_hex); it exists to sign commands in tests only.
func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "verify", "testdata", "sign-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		SeedHex string `json:"seed_hex"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(v.SeedHex)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

type signer struct {
	t   *testing.T
	key ed25519.PrivateKey
}

func (s signer) command(id uuid.UUID, org uuid.UUID, action string, ip netip.Addr, ttl int, issued time.Time) client.Claimed {
	s.t.Helper()
	cmd := verify.Command{
		V: 1, Kid: "csk-test-1", Purpose: "command", CommandID: id, OrganizationID: org, HostID: hostID,
		Action: action, IP: ip, TTLSeconds: ttl, IssuedAt: issued, ExpiresAt: issued.Add(10 * time.Minute),
	}
	canonical, err := verify.Canonical(cmd)
	if err != nil {
		s.t.Fatal(err)
	}
	sig := ed25519.Sign(s.key, append([]byte(verify.SignContext), canonical...))
	return client.Claimed{ID: id, Payload: canonical, Signature: b64(sig), SigningKeyID: "csk-test-1", ClaimToken: uuid.New()}
}

func (s signer) block(ip netip.Addr, ttl int) client.Claimed {
	return s.command(uuid.New(), orgID, verify.ActionBlock, ip, ttl, t0)
}

type result struct {
	id, token uuid.UUID
	status    string
	code      int
	output    string
}

type fakeAPI struct {
	mu        sync.Mutex
	onClaim   func(n int) // called on each claim (1-based), e.g. to move a fake clock
	claims    [][]client.Claimed
	claimErr  error
	results   []result
	resultErr error
	blocks    []uuid.UUID
	blocksErr error
	claimN    int
	blocksN   int
}

func (f *fakeAPI) Claim(_ context.Context, _ string) ([]client.Claimed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claimN++
	if f.onClaim != nil {
		f.onClaim(f.claimN)
	}
	if f.claimErr != nil {
		return nil, f.claimErr
	}
	if len(f.claims) == 0 {
		return nil, nil
	}
	c := f.claims[0]
	f.claims = f.claims[1:]
	return c, nil
}

func (f *fakeAPI) Result(_ context.Context, id, tok uuid.UUID, status string, code int, output string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results = append(f.results, result{id, tok, status, code, output})
	return f.resultErr
}

func (f *fakeAPI) Blocks(context.Context) ([]uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blocksN++
	return f.blocks, f.blocksErr
}

func (f *fakeAPI) Revoke(context.Context) error { return nil }

type fakeFW struct {
	exists   bool
	elems    map[netip.Addr]time.Duration
	blocks   []netip.Addr
	unblocks []netip.Addr
	ensures  int
	deletes  int
	// selfExpiring: like pf and WFP, no per-element kernel timeout.
	selfExpiring bool
}

func newFW() *fakeFW { return &fakeFW{exists: true, elems: map[netip.Addr]time.Duration{}} }

func (f *fakeFW) KernelExpiry() bool { return !f.selfExpiring }

func (f *fakeFW) Ensure() error         { f.ensures++; f.exists = true; return nil }
func (f *fakeFW) Exists() (bool, error) { return f.exists, nil }
func (f *fakeFW) Block(ip netip.Addr, ttl time.Duration) error {
	if !f.exists {
		return errors.New("no table")
	}
	f.blocks = append(f.blocks, ip)
	f.elems[ip] = ttl
	return nil
}
func (f *fakeFW) Unblock(ip netip.Addr) (bool, error) {
	f.unblocks = append(f.unblocks, ip)
	_, ok := f.elems[ip]
	delete(f.elems, ip)
	return ok, nil
}
func (f *fakeFW) Delete() error {
	f.deletes++
	f.exists = false
	f.elems = map[netip.Addr]time.Duration{}
	return nil
}
func (f *fakeFW) Management() ([]netip.Prefix, bool, error) { return nil, false, nil }

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newAgent(t *testing.T, api *fakeAPI, fw *fakeFW) (*Agent, *clock) {
	t.Helper()
	dir := t.TempDir()
	clk := &clock{now: t0.Add(time.Minute)}
	a := &Agent{
		API: api, FW: fw,
		StatePath:      filepath.Join(dir, "state.json"),
		CredentialPath: filepath.Join(dir, "credential"),
		DisabledPath:   filepath.Join(dir, "disabled"),
		Cfg:            config.Defaults(),
		HostID:         hostID,
		OrganizationID: orgID,
		Now:            clk.Now,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Resolve:        func(context.Context) ([]netip.Addr, error) { return nil, nil },
		ErrorPause:     time.Nanosecond,
	}
	if err := os.WriteFile(a.CredentialPath, []byte("csh_x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a, clk
}

func loadState(t *testing.T, a *Agent) state.State {
	t.Helper()
	s, err := state.Load(a.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestValidBlockIsAppliedAndReported(t *testing.T) {
	s := signer{t, testKey(t)}
	c := s.block(target, 86400)
	api := &fakeAPI{claims: [][]client.Claimed{{c}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.blocks) != 1 || fw.blocks[0] != target || fw.elems[target] != 86400*time.Second {
		t.Fatalf("firewall: %v %v", fw.blocks, fw.elems)
	}
	st := loadState(t, a)
	b, ok := st.Blocks[c.ID]
	if !ok || b.IP != target || !b.Reported || st.OrganizationID != orgID {
		t.Fatalf("state: %+v", st)
	}
	if len(api.results) != 1 || api.results[0] != (result{c.ID, c.ClaimToken, "succeeded", 0, "applied"}) {
		t.Fatalf("results: %+v", api.results)
	}
}

func TestRedeliveredCommandReportsTheStoredOutcome(t *testing.T) {
	s := signer{t, testKey(t)}
	c := s.block(target, 86400)
	again := c
	again.ClaimToken = uuid.New()
	api := &fakeAPI{claims: [][]client.Claimed{{c}, {again}}, resultErr: client.ErrUnavailable}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	for i := 0; i < 2; i++ {
		if err := a.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(fw.blocks) != 1 {
		t.Fatalf("applied %d times", len(fw.blocks))
	}
	if len(api.results) != 2 {
		t.Fatalf("results %+v", api.results)
	}
	r1, r2 := api.results[0], api.results[1]
	if r1.token == r2.token || r2.token != again.ClaimToken {
		t.Fatal("the redelivery must be reported with its new claim token")
	}
	if r1.status != r2.status || r1.output != r2.output || r1.code != r2.code || r2.output != "applied" {
		t.Fatalf("outcomes differ: %+v %+v", r1, r2)
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestRedeliveryAfterRestartUsesThePersistedJournal(t *testing.T) {
	s := signer{t, testKey(t)}
	c := s.block(target, 86400)
	api := &fakeAPI{claims: [][]client.Claimed{{c}}, resultErr: client.ErrUnavailable}
	fw := newFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	again := c
	again.ClaimToken = uuid.New()
	api2 := &fakeAPI{claims: [][]client.Claimed{{again}}}
	b := &Agent{API: api2, FW: fw, StatePath: a.StatePath, CredentialPath: a.CredentialPath, DisabledPath: a.DisabledPath,
		Cfg: a.Cfg, HostID: hostID, OrganizationID: orgID, Now: clk.Now, Logger: a.Logger, Resolve: a.Resolve, ErrorPause: time.Nanosecond}
	if err := b.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	blocksBefore := len(fw.blocks)
	if err := b.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.blocks) != blocksBefore {
		t.Fatal("redelivered command applied again")
	}
	if len(api2.results) != 1 || api2.results[0].output != "applied" || api2.results[0].token != again.ClaimToken {
		t.Fatalf("results %+v", api2.results)
	}
}

func TestDenylistedTargetIsRefused(t *testing.T) {
	route := filepath.Join(t.TempDir(), "route")
	// 203.0.113.7 as the default gateway (host byte order, little-endian).
	content := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t077100CB\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
	if err := os.WriteFile(route, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	s := signer{t, testKey(t)}
	c := s.block(target, 86400)
	api := &fakeAPI{claims: [][]client.Claimed{{c}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	a.Sources = denylist.Sources{ProcRoute: route, Nft: fw}
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.blocks) != 0 {
		t.Fatalf("blocked %v", fw.blocks)
	}
	if len(api.results) != 1 || api.results[0].status != "failed" || api.results[0].output != "rejected:denylist:gateway" {
		t.Fatalf("results %+v", api.results)
	}
}

func TestDisabledRejectsEverything(t *testing.T) {
	s := signer{t, testKey(t)}
	block := s.block(target, 86400)
	unblock := s.command(uuid.New(), orgID, verify.ActionUnblock, target, 0, t0)
	api := &fakeAPI{claims: [][]client.Claimed{{block, unblock}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := os.WriteFile(a.DisabledPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.blocks)+len(fw.unblocks) != 0 {
		t.Fatalf("firewall touched: %v %v", fw.blocks, fw.unblocks)
	}
	for _, r := range api.results {
		if r.status != "failed" || r.output != "rejected:disabled" {
			t.Fatalf("result %+v", r)
		}
	}
	if len(api.results) != 2 {
		t.Fatalf("results %+v", api.results)
	}
}

func TestRateLimit(t *testing.T) {
	s := signer{t, testKey(t)}
	var claims [][]client.Claimed
	for i := 0; i < 61; i++ {
		ip := netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)})
		if i%MaxPerClaim == 0 {
			claims = append(claims, nil)
		}
		claims[len(claims)-1] = append(claims[len(claims)-1], s.block(ip, 3600))
	}
	api := &fakeAPI{claims: claims}
	fw := newFW()
	a, clk := newAgent(t, api, fw)
	for range claims {
		if err := a.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(fw.blocks) != 60 {
		t.Fatalf("applied %d", len(fw.blocks))
	}
	last := api.results[60]
	if last.status != "failed" || last.output != "rejected:limit" {
		t.Fatalf("61st: %+v", last)
	}
	// A minute later the window has moved.
	clk.now = clk.now.Add(time.Minute)
	api.claims = [][]client.Claimed{{s.command(uuid.New(), orgID, verify.ActionBlock, netip.MustParseAddr("203.0.113.200"), 3600, clk.now.Add(-time.Minute))}}
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.results[len(api.results)-1].output != "applied" {
		t.Fatalf("after a minute: %+v", api.results[len(api.results)-1])
	}
}

func TestActiveLimit(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 3600), s.block(netip.MustParseAddr("203.0.113.8"), 3600), s.block(target, 7200)}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	a.Cfg.MaxActive = 1
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := []string{api.results[0].output, api.results[1].output, api.results[2].output}
	if got[0] != "applied" || got[1] != "rejected:limit" || got[2] != "applied" {
		t.Fatalf("got %v (refreshing an address already blocked is not a new block)", got)
	}
}

func TestWrongOrganizationIsRefused(t *testing.T) {
	s := signer{t, testKey(t)}
	first := s.block(target, 3600)
	foreign := s.command(uuid.New(), otherOr, verify.ActionBlock, netip.MustParseAddr("203.0.113.9"), 3600, t0)
	api := &fakeAPI{claims: [][]client.Claimed{{first, foreign}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.blocks) != 1 || fw.blocks[0] != target {
		t.Fatalf("blocks %v", fw.blocks)
	}
	if api.results[1].status != "failed" || api.results[1].output != "rejected:wrong_organization" {
		t.Fatalf("result %+v", api.results[1])
	}
	if st := loadState(t, a); st.OrganizationID != orgID {
		t.Fatalf("pinned organization %v", st.OrganizationID)
	}
}

// newPinnedAgent is an agent enrolled into org, on a given state file.
func newPinnedAgent(t *testing.T, api *fakeAPI, fw *fakeFW, org uuid.UUID, statePath string) *Agent {
	t.Helper()
	dir := t.TempDir()
	if statePath == "" {
		statePath = filepath.Join(dir, "state.json")
	}
	clk := &clock{now: t0.Add(time.Minute)}
	a := &Agent{
		API: api, FW: fw,
		StatePath:      statePath,
		CredentialPath: filepath.Join(dir, "credential"),
		DisabledPath:   filepath.Join(dir, "disabled"),
		Cfg:            config.Defaults(),
		HostID:         hostID,
		OrganizationID: org,
		Now:            clk.Now,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Resolve:        func(context.Context) ([]netip.Addr, error) { return nil, nil },
		ErrorPause:     time.Nanosecond,
	}
	if err := a.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPinnedOrganizationRefusesEvenTheFirstCommand(t *testing.T) {
	s := signer{t, testKey(t)}
	// Pinned at enrolment to otherOr: a validly signed command for orgID,
	// arriving first, must not be trusted.
	c := s.block(target, 3600)
	ok := s.command(uuid.New(), otherOr, verify.ActionBlock, netip.MustParseAddr("203.0.113.9"), 3600, t0)
	api := &fakeAPI{claims: [][]client.Claimed{{c, ok}}}
	fw := newFW()
	a := newPinnedAgent(t, api, fw, otherOr, "")
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.results[0].status != "failed" || api.results[0].output != "rejected:wrong_organization" {
		t.Fatalf("first command: %+v", api.results[0])
	}
	if api.results[1].output != "applied" {
		t.Fatalf("second command: %+v", api.results[1])
	}
	if len(fw.blocks) != 1 || fw.blocks[0] != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("blocks %v", fw.blocks)
	}
	if st := loadState(t, a); st.OrganizationID != otherOr {
		t.Fatalf("state organization %v", st.OrganizationID)
	}
}

func TestStateOfAnotherOrganizationIsDiscarded(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 86400)}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw) // enrolled into orgID
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The credential now says otherOr: the stored blocks of orgID are not
	// put back, and the state is pinned to the credential's organization.
	fw2 := newFW()
	b := newPinnedAgent(t, &fakeAPI{}, fw2, otherOr, a.StatePath)
	if len(fw2.blocks) != 0 {
		t.Fatalf("blocks of another organization reapplied: %v", fw2.blocks)
	}
	if b.st.OrganizationID != otherOr || len(b.st.Blocks) != 0 {
		t.Fatalf("state %+v", b.st)
	}
}

// TestNoOrganizationNoStart: the organization comes from enrolment only;
// an agent without one never starts and never pins it from a command.
func TestNoOrganizationNoStart(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 3600)}}}
	fw := newFW()
	dir := t.TempDir()
	a := &Agent{API: api, FW: fw, StatePath: filepath.Join(dir, "s"), CredentialPath: filepath.Join(dir, "c"), DisabledPath: filepath.Join(dir, "d"),
		Cfg: config.Defaults(), HostID: hostID, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Resolve: func(context.Context) ([]netip.Addr, error) { return nil, nil }}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := a.Run(ctx); err == nil || errors.Is(err, ErrExitRevoked) {
		t.Fatalf("Run without an organization: %v", err)
	}
	if api.claimN != 0 || len(fw.blocks) != 0 {
		t.Fatalf("claimed %d, blocked %v", api.claimN, fw.blocks)
	}
}

func TestCommandIDMustMatchTheClaim(t *testing.T) {
	s := signer{t, testKey(t)}
	c := s.block(target, 3600)
	c.ID = uuid.New() // a signed command replayed under another row id
	api := &fakeAPI{claims: [][]client.Claimed{{c}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.blocks) != 0 || api.results[0].output != "rejected:payload" {
		t.Fatalf("blocks %v results %+v", fw.blocks, api.results)
	}
}

func TestBadSignatureAndExpiredAreRefused(t *testing.T) {
	s := signer{t, testKey(t)}
	forged := s.block(target, 3600)
	forged.Signature = s.block(netip.MustParseAddr("203.0.113.8"), 3600).Signature
	expired := s.command(uuid.New(), orgID, verify.ActionBlock, target, 3600, t0.Add(-time.Hour))
	api := &fakeAPI{claims: [][]client.Claimed{{forged, expired}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.blocks) != 0 || api.results[0].output != "rejected:signature" || api.results[1].output != "rejected:expired" {
		t.Fatalf("blocks %v results %+v", fw.blocks, api.results)
	}
}

// TestUnverifiedCommandIsNotJournaled: junk delivered under the id of a
// real pending command must not pre-empt it. The junk is refused, and the
// real command, delivered later under the same id, is applied.
func TestUnverifiedCommandIsNotJournaled(t *testing.T) {
	s := signer{t, testKey(t)}
	real := s.block(target, 3600)
	junk := real
	junk.Signature = s.block(netip.MustParseAddr("203.0.113.8"), 3600).Signature
	junk.ClaimToken = uuid.New()
	api := &fakeAPI{claims: [][]client.Claimed{{junk}, {real}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.results[0].output != "rejected:signature" {
		t.Fatalf("junk: %+v", api.results[0])
	}
	if _, ok := loadState(t, a).Seen[real.ID]; ok {
		t.Fatal("an unverified command was journaled")
	}
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.results[1].output != "applied" || len(fw.blocks) != 1 {
		t.Fatalf("real command pre-empted: %+v %v", api.results[1], fw.blocks)
	}
}

// TestSignedCommandUnderAnotherIDIsNotJournaled: a valid command Y replayed
// under the id of a pending X is refused and does not take X's place.
func TestSignedCommandUnderAnotherIDIsNotJournaled(t *testing.T) {
	s := signer{t, testKey(t)}
	x := s.block(target, 3600)
	y := s.block(netip.MustParseAddr("203.0.113.8"), 3600)
	y.ID = x.ID
	api := &fakeAPI{claims: [][]client.Claimed{{y}, {x}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	for i := 0; i < 2; i++ {
		if err := a.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if api.results[0].output != "rejected:payload" || api.results[1].output != "applied" {
		t.Fatalf("results %+v", api.results)
	}
	if len(fw.blocks) != 1 || fw.blocks[0] != target {
		t.Fatalf("blocks %v", fw.blocks)
	}
}

func TestClaimIsCappedAtTheGatewayMaximum(t *testing.T) {
	if MaxPerClaim > 50 || MaxPerClaim < 1 {
		t.Fatalf("MaxPerClaim %d", MaxPerClaim)
	}
	s := signer{t, testKey(t)}
	var batch []client.Claimed
	for i := 0; i < 3*MaxPerClaim; i++ {
		batch = append(batch, s.block(netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)}), 3600))
	}
	api := &fakeAPI{claims: [][]client.Claimed{batch}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(api.results) != MaxPerClaim || len(fw.blocks) != MaxPerClaim {
		t.Fatalf("processed %d results, %d blocks", len(api.results), len(fw.blocks))
	}
	for i, r := range api.results {
		if r.id != batch[i].ID {
			t.Fatalf("result %d is for %v, want the claim order", i, r.id)
		}
	}
}

// TestStateWrittenOncePerClaim: one write for the decisions of the claim,
// one for the results confirmed by the gateway, whatever the claim size.
func TestStateWrittenOncePerClaim(t *testing.T) {
	s := signer{t, testKey(t)}
	var batch []client.Claimed
	for i := 0; i < MaxPerClaim; i++ {
		batch = append(batch, s.block(netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)}), 3600))
	}
	forged := s.block(netip.MustParseAddr("203.0.113.200"), 3600)
	forged.Signature = batch[0].Signature
	api := &fakeAPI{claims: [][]client.Claimed{batch, {forged}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	before := a.saves
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := a.saves - before; n > 2 {
		t.Fatalf("%d state writes for one claim", n)
	}
	before = a.saves
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := a.saves - before; n != 0 {
		t.Fatalf("an unverified command caused %d state writes", n)
	}
}

func TestUnblock(t *testing.T) {
	s := signer{t, testKey(t)}
	block := s.block(target, 3600)
	unblock := s.command(uuid.New(), orgID, verify.ActionUnblock, target, 0, t0)
	unblockAgain := s.command(uuid.New(), orgID, verify.ActionUnblock, target, 0, t0)
	api := &fakeAPI{claims: [][]client.Claimed{{block, unblock, unblockAgain}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.results[1].output != "applied" || api.results[2].output != "noop" || api.results[2].status != "succeeded" {
		t.Fatalf("results %+v", api.results)
	}
	if st := loadState(t, a); len(st.Blocks) != 0 {
		t.Fatalf("state keeps %v", st.Blocks)
	}
}

func TestUnauthorizedNeverPurges(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 86400)}}}
	fw := newFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	api.claimErr, api.blocksErr = client.ErrUnauthorized, client.ErrUnauthorized
	for i := 0; i < 10; i++ {
		clk.now = clk.now.Add(ReconcileEvery) // every cycle also reconciles
		if err := a.cycle(context.Background()); !errors.Is(err, client.ErrUnauthorized) {
			t.Fatalf("cycle %d: %v", i, err)
		}
	}
	if api.blocksN < 10 {
		t.Fatalf("reconciliation ran %d times", api.blocksN)
	}
	if len(fw.unblocks) != 0 || fw.deletes != 0 {
		t.Fatalf("unblocks %v deletes %d", fw.unblocks, fw.deletes)
	}
	if _, ok := fw.elems[target]; !ok {
		t.Fatal("block removed")
	}
	if _, err := os.Stat(a.CredentialPath); err != nil {
		t.Fatal("credential removed on a 401")
	}
	if st := loadState(t, a); len(st.Blocks) != 1 {
		t.Fatalf("state %+v", st.Blocks)
	}
}

// assertRevoked: a 410 removes the credential and the state and stops the
// agent, but never touches the table: a 410 is not signed, so the blocks
// already applied stay until their signed TTL ends (kernel set timeout).
func assertRevoked(t *testing.T, a *Agent, fw *fakeFW, err error) {
	t.Helper()
	if !errors.Is(err, ErrExitRevoked) {
		t.Fatalf("Run: %v", err)
	}
	if fw.deletes != 0 || !fw.exists || len(fw.unblocks) != 0 {
		t.Fatalf("a 410 lifted protection: deletes %d unblocks %v", fw.deletes, fw.unblocks)
	}
	for _, p := range []string{a.CredentialPath, a.StatePath} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still present", p)
		}
	}
}

func TestRevokedKeepsBlocksAndStops(t *testing.T) {
	s := signer{t, testKey(t)}
	c := s.block(target, 86400)
	api := &fakeAPI{claims: [][]client.Claimed{{c}}, blocks: []uuid.UUID{c.ID}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	api.claimErr = client.ErrRevoked
	claims := api.claimN
	assertRevoked(t, a, fw, a.Run(context.Background()))
	if ttl, ok := fw.elems[target]; !ok || ttl != 86400*time.Second {
		t.Fatalf("block not kept with its remaining signed TTL: %v %v", ok, ttl)
	}
	if api.claimN != claims+1 {
		t.Fatalf("claimed again after the 410: %d", api.claimN-claims)
	}
}

func TestRevokedOnBlocksKeepsTheTable(t *testing.T) {
	api := &fakeAPI{blocksErr: client.ErrRevoked}
	fw := newFW()
	dir := t.TempDir()
	a := &Agent{API: api, FW: fw, StatePath: filepath.Join(dir, "s"), CredentialPath: filepath.Join(dir, "c"), DisabledPath: filepath.Join(dir, "d"),
		Cfg: config.Defaults(), HostID: hostID, OrganizationID: orgID, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Resolve: func(context.Context) ([]netip.Addr, error) { return nil, nil }}
	assertRevoked(t, a, fw, a.Run(context.Background()))
}

func TestRevokedOnResultKeepsTheBlock(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 86400)}}, resultErr: client.ErrRevoked}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	assertRevoked(t, a, fw, a.cycle(context.Background()))
	if _, ok := fw.elems[target]; !ok {
		t.Fatal("block removed on a 410")
	}
}

func TestReconcileRemovesOnlyWhatTheServerDropped(t *testing.T) {
	s := signer{t, testKey(t)}
	ipB := netip.MustParseAddr("203.0.113.8")
	cA, cB := s.block(target, 86400), s.block(ipB, 86400)
	api := &fakeAPI{claims: [][]client.Claimed{{cA, cB}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}

	api.blocksErr = client.ErrUnavailable
	if err := a.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.unblocks) != 0 {
		t.Fatalf("unreachable server removed %v", fw.unblocks)
	}

	api.blocksErr = nil
	api.blocks = []uuid.UUID{cA.ID}
	if err := a.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.unblocks) != 1 || fw.unblocks[0] != ipB {
		t.Fatalf("unblocks %v", fw.unblocks)
	}
	st := loadState(t, a)
	if _, ok := st.Blocks[cA.ID]; !ok || len(st.Blocks) != 1 {
		t.Fatalf("state %+v", st.Blocks)
	}
}

func TestReconcileKeepsUnreportedBlocks(t *testing.T) {
	s := signer{t, testKey(t)}
	c := s.block(target, 86400)
	api := &fakeAPI{claims: [][]client.Claimed{{c}}, resultErr: client.ErrUnavailable}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	api.blocks = []uuid.UUID{}
	if err := a.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw.unblocks) != 0 {
		t.Fatal("a block whose result never reached the server was removed")
	}
}

func TestTableRebuiltAfterFlush(t *testing.T) {
	s := signer{t, testKey(t)}
	ipB := netip.MustParseAddr("203.0.113.8")
	short := s.block(ipB, 60)
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 86400), short}}}
	fw := newFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// `systemctl reload nftables` flushed the ruleset; the short block is over.
	fw.exists = false
	fw.elems = map[netip.Addr]time.Duration{}
	ensures := fw.ensures
	clk.now = clk.now.Add(2 * time.Minute)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fw.ensures != ensures+1 || !fw.exists {
		t.Fatal("table not recreated")
	}
	if len(fw.elems) != 1 {
		t.Fatalf("elements %v", fw.elems)
	}
	ttl, ok := fw.elems[target]
	if !ok || ttl != 86400*time.Second-2*time.Minute {
		t.Fatalf("remaining time %v", ttl)
	}
}

func TestTamperedStateIsNotReapplied(t *testing.T) {
	s := signer{t, testKey(t)}
	c := s.block(target, 86400)
	api := &fakeAPI{claims: [][]client.Claimed{{c}}}
	fw := newFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := loadState(t, a)
	b := st.Blocks[c.ID]
	b.IP = netip.MustParseAddr("198.51.100.99") // edited on disk
	st.Blocks[c.ID] = b
	if err := st.Save(a.StatePath); err != nil {
		t.Fatal(err)
	}
	fw2 := newFW()
	a2 := &Agent{API: &fakeAPI{}, FW: fw2, StatePath: a.StatePath, CredentialPath: a.CredentialPath, DisabledPath: a.DisabledPath,
		Cfg: a.Cfg, HostID: hostID, OrganizationID: orgID, Now: a.Now, Logger: a.Logger, Resolve: a.Resolve}
	if err := a2.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fw2.blocks) != 0 {
		t.Fatalf("tampered block reapplied: %v", fw2.blocks)
	}
}

func TestCorruptStateAtStartIsEmptyAndRuns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte(`{"host_id":"3333`), 0o600); err != nil {
		t.Fatal(err)
	}
	fw := newFW()
	a := &Agent{API: &fakeAPI{}, FW: fw, StatePath: path, CredentialPath: filepath.Join(dir, "c"), DisabledPath: filepath.Join(dir, "d"),
		Cfg: config.Defaults(), HostID: hostID, OrganizationID: orgID, Now: func() time.Time { return t0 }, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Resolve: func(context.Context) ([]netip.Addr, error) { return nil, nil }}
	if err := a.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.st.HostID != hostID || len(a.st.Blocks) != 0 {
		t.Fatalf("state %+v", a.st)
	}
}
