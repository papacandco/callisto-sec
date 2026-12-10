package nft

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRulesAreDropOnly(t *testing.T) {
	if Table != "callisto_sec" {
		t.Fatalf("table %q", Table)
	}
	if Pre.Name != "pre" || Pre.Type != "filter" || Pre.Hook != "prerouting" || Pre.Priority != -300 || Pre.Policy != "accept" {
		t.Fatalf("chain spec: %+v", Pre)
	}
	if len(Pre.Rules) != 2 {
		t.Fatalf("want 2 rules, got %d", len(Pre.Rules))
	}
	want := []RuleSpec{{Family: "ip", Set: "block4", Verdict: "drop"}, {Family: "ip6", Set: "block6", Verdict: "drop"}}
	if !slices.Equal(Pre.Rules, want) {
		t.Fatalf("rules: %+v", Pre.Rules)
	}
	for _, r := range Pre.Rules {
		if r.Verdict != "drop" {
			t.Fatalf("non-drop verdict %q", r.Verdict)
		}
	}
	wantSets := []SetSpec{
		{Name: "block4", KeyType: "ipv4_addr", Size: SetSize, Timeout: true},
		{Name: "block6", KeyType: "ipv6_addr", Size: SetSize, Timeout: true},
	}
	if !slices.Equal(Sets, wantSets) || SetSize != 5000 {
		t.Fatalf("sets: %+v (size %d)", Sets, SetSize)
	}
}

// TestNeverFlushesTheRuleset: the agent only ever touches its own table.
func TestNeverFlushesTheRuleset(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"FlushRuleset", "FlushTable", "ListTable(", "ChainPolicyDrop", "VerdictAccept"} {
			if strings.Contains(string(src), banned) {
				t.Errorf("%s uses %s", f, banned)
			}
		}
	}
}

func TestRangeToPrefixes(t *testing.T) {
	cases := []struct {
		start, end string // end exclusive; "" = to the top of the space
		want       []string
	}{
		{"41.0.0.0", "41.1.0.0", []string{"41.0.0.0/16"}},
		{"1.2.3.4", "1.2.3.5", []string{"1.2.3.4/32"}},
		{"10.0.0.1", "10.0.0.4", []string{"10.0.0.1/32", "10.0.0.2/31"}},
		{"255.255.255.0", "", []string{"255.255.255.0/24"}},
		{"2001:db8:aa::", "2001:db8:ab::", []string{"2001:db8:aa::/48"}},
	}
	for _, c := range cases {
		start := netip.MustParseAddr(c.start)
		var end netip.Addr
		if c.end != "" {
			end = netip.MustParseAddr(c.end)
		}
		var got []string
		for _, p := range rangeToPrefixes(start, end) {
			got = append(got, p.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s-%s: got %v, want %v", c.start, c.end, got, c.want)
		}
	}
}

func TestIntervalElementsToPrefixes(t *testing.T) {
	// The kernel dumps interval sets in reverse order, with an end marker
	// per range (exclusive) and sometimes a leading 0.0.0.0 end marker.
	elems := []element{
		{key: netip.MustParseAddr("41.1.0.0"), end: true},
		{key: netip.MustParseAddr("41.0.0.0")},
		{key: netip.MustParseAddr("1.2.3.5"), end: true},
		{key: netip.MustParseAddr("1.2.3.4")},
		{key: netip.MustParseAddr("0.0.0.0"), end: true},
	}
	var got []string
	for _, p := range intervalToPrefixes(elems) {
		got = append(got, p.String())
	}
	want := []string{"1.2.3.4/32", "41.0.0.0/16"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
