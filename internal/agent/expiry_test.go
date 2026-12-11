//go:build devkeys

package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/papacandco/callisto-sec/internal/client"
)

// Firewalls without a per-element kernel timeout (pf, WFP): the agent
// expires its own blocks, starts from an emptied table, and drains instead
// of exiting on a 410.

var ctxBg = context.Background()

func newSelfExpiringFW() *fakeFW {
	f := newFW()
	f.selfExpiring = true
	return f
}

func TestSelfExpiringFirewallUnblocksWhenTheLastOrderEnds(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 60)}}}
	fw := newSelfExpiringFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	if _, ok := fw.elems[target]; !ok {
		t.Fatal("block not applied")
	}
	clk.now = clk.now.Add(59 * time.Second)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	if _, ok := fw.elems[target]; !ok || len(fw.unblocks) != 0 {
		t.Fatalf("removed before its end: %v", fw.unblocks)
	}
	clk.now = clk.now.Add(2 * time.Second)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	if _, ok := fw.elems[target]; ok {
		t.Fatal("an expired block is still in the firewall")
	}
	if len(loadState(t, a).Blocks) != 0 {
		t.Fatal("the expired block is still in the state")
	}
}

func TestSelfExpiringFirewallKeepsAnAddressALaterOrderStillHolds(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 60), s.block(target, 3600)}}}
	fw := newSelfExpiringFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	clk.now = clk.now.Add(2 * time.Minute)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	if _, ok := fw.elems[target]; !ok || len(fw.unblocks) != 0 {
		t.Fatalf("unblocked while another order holds it: %v", fw.unblocks)
	}
}

// A kernel-expiry firewall expires on its own: the agent never unblocks for time.
func TestKernelExpiryFirewallIsNeverUnblockedForTime(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 60)}}}
	fw := newFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	clk.now = clk.now.Add(2 * time.Minute)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	if len(fw.unblocks) != 0 {
		t.Fatalf("unblocked by the agent: %v", fw.unblocks)
	}
}

// Nothing the previous run left behind survives a start: the table is
// emptied, then the live blocks of the state come back.
func TestSelfExpiringStartEmptiesTheTableThenReapplies(t *testing.T) {
	s := signer{t, testKey(t)}
	c := s.block(target, 3600)
	// The server still lists it: the start's reconciliation keeps it.
	api := &fakeAPI{claims: [][]client.Claimed{{c}}, blocks: []uuid.UUID{c.ID}}
	fw := newSelfExpiringFW()
	a, _ := newAgent(t, api, fw)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	stale := netip.MustParseAddr("198.51.100.9")
	fw.elems[stale] = time.Hour
	deletes := fw.deletes
	if err := a.start(ctxBg); err != nil {
		t.Fatal(err)
	}
	if fw.deletes != deletes+1 {
		t.Fatalf("table not emptied at start: %d deletes", fw.deletes-deletes)
	}
	if _, ok := fw.elems[stale]; ok {
		t.Fatal("a leftover element survived the start")
	}
	if _, ok := fw.elems[target]; !ok {
		t.Fatal("the live block was not put back")
	}
}

func TestKernelExpiryStartLeavesTheTable(t *testing.T) {
	fw := newFW()
	stale := netip.MustParseAddr("198.51.100.9")
	fw.elems[stale] = time.Hour
	newAgent(t, &fakeAPI{}, fw)
	if fw.deletes != 0 {
		t.Fatalf("nftables table deleted at start: %d", fw.deletes)
	}
}

// A 410 is not signed: protection stays until each block's signed end, then
// the agent removes the state and stops (78). No claim after the 410.
func TestRevokedWithoutKernelExpiryDrainsThenStops(t *testing.T) {
	s := signer{t, testKey(t)}
	c := s.block(target, 120)
	api := &fakeAPI{claims: [][]client.Claimed{{c}}, blocks: []uuid.UUID{c.ID}}
	fw := newSelfExpiringFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	end := clk.now.Add(120 * time.Second)
	api.claimErr = client.ErrRevoked
	slept := false
	a.Sleep = func(_ context.Context, d time.Duration) {
		if d <= 0 {
			t.Fatalf("drain wait %v", d)
		}
		if clk.now.Before(end) {
			slept = true
			if _, ok := fw.elems[target]; !ok {
				t.Fatal("a 410 lifted a block before its signed end")
			}
			if _, err := os.Stat(a.CredentialPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("credential kept while draining")
			}
			if _, err := os.Stat(a.StatePath); err != nil {
				t.Fatal("state removed while blocks remain")
			}
		}
		clk.now = clk.now.Add(d)
	}
	claims := api.claimN
	err := a.Run(ctxBg)
	if !errors.Is(err, ErrExitRevoked) {
		t.Fatalf("Run: %v", err)
	}
	if !slept {
		t.Fatal("the agent did not wait for the blocks to end")
	}
	if clk.now.Before(end) {
		t.Fatalf("stopped at %v, before the signed end %v", clk.now, end)
	}
	if _, ok := fw.elems[target]; ok {
		t.Fatal("block kept after its signed end")
	}
	if api.claimN != claims+1 {
		t.Fatalf("claimed %d more times after the 410", api.claimN-claims-1)
	}
	if _, err := os.Stat(a.StatePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state kept after the drain")
	}
}

// Restarted mid-drain (credential gone, state present): Drain finishes the
// job without the gateway.
func TestDrainResumesWithoutACredential(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 120)}}}
	fw := newSelfExpiringFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(a.CredentialPath); err != nil {
		t.Fatal(err)
	}

	fw2 := newSelfExpiringFW()
	stale := netip.MustParseAddr("198.51.100.9")
	fw2.elems[stale] = time.Hour
	b := &Agent{
		FW: fw2, StatePath: a.StatePath, CredentialPath: a.CredentialPath, DisabledPath: a.DisabledPath,
		Now: clk.Now, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	reapplied := false
	b.Sleep = func(_ context.Context, d time.Duration) {
		if _, ok := fw2.elems[target]; ok {
			reapplied = true
		}
		clk.now = clk.now.Add(d)
	}
	if err := b.Drain(ctxBg); !errors.Is(err, ErrExitRevoked) {
		t.Fatalf("Drain: %v", err)
	}
	if !reapplied {
		t.Fatal("the live block was not held during the drain")
	}
	if len(fw2.elems) != 0 {
		t.Fatalf("firewall not empty after the drain: %v", fw2.elems)
	}
	if _, err := os.Stat(a.StatePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state kept after the drain")
	}
}

// A state file whose stored orders no longer verify is never trusted for a drain.
func TestDrainDropsBlocksThatNoLongerVerify(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 120)}}}
	fw := newSelfExpiringFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	st := loadState(t, a)
	for id, blk := range st.Blocks {
		blk.Signature = b64(make([]byte, 64))
		st.Blocks[id] = blk
	}
	if err := st.Save(a.StatePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(a.CredentialPath); err != nil {
		t.Fatal(err)
	}
	fw2 := newSelfExpiringFW()
	b := &Agent{FW: fw2, StatePath: a.StatePath, CredentialPath: a.CredentialPath, DisabledPath: a.DisabledPath,
		Now: clk.Now, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sleep: func(context.Context, time.Duration) { t.Fatal("waited for a block that does not verify") }}
	if err := b.Drain(ctxBg); !errors.Is(err, ErrExitRevoked) {
		t.Fatalf("Drain: %v", err)
	}
	if len(fw2.blocks) != 0 {
		t.Fatalf("applied an unverified block: %v", fw2.blocks)
	}
}

// `callisto-sec enroll` during a drain writes a new credential: the drain
// stops at once and leaves the state to the new identity (which empties the
// table at its start) instead of deleting or overwriting it.
func TestDrainStopsWhenTheHostIsReenrolled(t *testing.T) {
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{{s.block(target, 120)}}}
	fw := newSelfExpiringFW()
	a, clk := newAgent(t, api, fw)
	if err := a.cycle(ctxBg); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(a.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	b := &Agent{FW: newSelfExpiringFW(), StatePath: a.StatePath, CredentialPath: a.CredentialPath, DisabledPath: a.DisabledPath,
		Now: clk.Now, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Sleep: func(context.Context, time.Duration) { t.Fatal("kept draining after a re-enrollment") }}
	if err := b.Drain(ctxBg); !errors.Is(err, ErrReenrolled) {
		t.Fatalf("Drain: %v", err)
	}
	after, err := os.ReadFile(a.StatePath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("state touched by the stopped drain: %v", err)
	}
}
