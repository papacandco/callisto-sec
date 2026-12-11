//go:build wfpint && windows

// Integration tests: they add and delete WFP objects. Run them ONLY on a
// disposable CI runner (.github/workflows/fwint.yml), elevated, with
// CALLISTO_SEC_FWINT=1:
//
//	$env:CALLISTO_SEC_FWINT = '1'; go test -tags wfpint -v ./internal/wfp/
package wfp

import (
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/tailscale/wf"
)

func live(t *testing.T) *WFP {
	t.Helper()
	if os.Getenv("CALLISTO_SEC_FWINT") != "1" {
		t.Skip("CALLISTO_SEC_FWINT=1 not set: refusing to touch WFP outside CI")
	}
	w, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Delete() })
	return w
}

func ourRules(t *testing.T) map[wf.RuleID]*wf.Rule {
	t.Helper()
	out := map[wf.RuleID]*wf.Rule{}
	err := with(func(s *wf.Session) error {
		rules, err := s.Rules()
		for _, r := range rules {
			if r.Sublayer == sublayerID {
				out[r.ID] = r
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRoundTrip(t *testing.T) {
	w := live(t)
	if err := w.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := w.Ensure(); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	if ok, err := w.Exists(); err != nil || !ok {
		t.Fatalf("Exists after Ensure: %v %v", ok, err)
	}
	v4, v6 := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")
	for _, ip := range []netip.Addr{v4, v6} {
		if err := w.Block(ip, time.Hour); err != nil {
			t.Fatalf("Block %s: %v", ip, err)
		}
		if err := w.Block(ip, time.Hour); err != nil {
			t.Fatalf("second Block %s: %v", ip, err)
		}
	}
	rules := ourRules(t)
	if len(rules) != 2 {
		t.Fatalf("%d filters in the sublayer, want 2", len(rules))
	}
	r4, ok := rules[wf.RuleID(RuleID(v4))]
	if !ok || r4.Layer != wf.LayerInboundIPPacketV4 || r4.Action != wf.ActionBlock || r4.Persistent {
		t.Fatalf("v4 filter %+v", r4)
	}
	r6, ok := rules[wf.RuleID(RuleID(v6))]
	if !ok || r6.Layer != wf.LayerInboundIPPacketV6 {
		t.Fatalf("v6 filter %+v", r6)
	}
	if removed, err := w.Unblock(v4); err != nil || !removed {
		t.Fatalf("Unblock: %v %v", removed, err)
	}
	if removed, err := w.Unblock(v4); err != nil || removed {
		t.Fatalf("second Unblock: %v %v", removed, err)
	}
	if err := w.Delete(); err != nil {
		t.Fatal(err)
	}
	if ok, err := w.Exists(); err != nil || ok {
		t.Fatalf("Exists after Delete: %v %v", ok, err)
	}
	if len(ourRules(t)) != 0 {
		t.Fatal("filters left after Delete")
	}
	if err := w.Delete(); err != nil {
		t.Fatalf("Delete twice: %v", err)
	}
}

// Delete removes the agent's objects and never anybody else's.
func TestDeleteLeavesOtherProvidersAlone(t *testing.T) {
	w := live(t)
	otherProvider := wf.ProviderID(GUID{0x11111111, 0x2222, 0x4333, [8]byte{0x84, 0x44, 0x55, 0x55, 0x66, 0x66, 0x77, 0x77}})
	otherSublayer := wf.SublayerID(GUID{0x11111111, 0x2222, 0x4333, [8]byte{0x84, 0x44, 0x55, 0x55, 0x66, 0x66, 0x77, 0x78}})
	otherRule := wf.RuleID(GUID{0x11111111, 0x2222, 0x4333, [8]byte{0x84, 0x44, 0x55, 0x55, 0x66, 0x66, 0x77, 0x79}})
	t.Cleanup(func() {
		_ = with(func(s *wf.Session) error {
			_ = s.DeleteRule(otherRule)
			_ = s.DeleteSublayer(otherSublayer)
			return s.DeleteProvider(otherProvider)
		})
	})
	err := with(func(s *wf.Session) error {
		if err := s.AddProvider(&wf.Provider{ID: otherProvider, Name: "callisto-sec test other"}); err != nil {
			return err
		}
		if err := s.AddSublayer(&wf.Sublayer{ID: otherSublayer, Name: "callisto-sec test other", Provider: otherProvider}); err != nil {
			return err
		}
		return s.AddRule(&wf.Rule{
			ID: otherRule, Name: "callisto-sec test other", Layer: wf.LayerInboundIPPacketV4,
			Sublayer: otherSublayer, Provider: otherProvider, Action: wf.ActionBlock,
			Conditions: []*wf.Match{{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: netip.MustParseAddr("198.51.100.99")}},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := w.Block(netip.MustParseAddr("203.0.113.8"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := w.Delete(); err != nil {
		t.Fatal(err)
	}
	found := false
	err = with(func(s *wf.Session) error {
		rules, err := s.Rules()
		for _, r := range rules {
			if r.ID == otherRule {
				found = true
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("Delete removed another provider's filter")
	}
}
