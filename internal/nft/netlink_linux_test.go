//go:build linux

package nft

import (
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// TestBuiltExpressionsAreDropOnly checks the netlink objects built from the
// spec, without talking to the kernel.
func TestBuiltExpressionsAreDropOnly(t *testing.T) {
	tbl := table()
	if tbl.Name != "callisto_sec" || tbl.Family != nftables.TableFamilyINet {
		t.Fatalf("table %+v", tbl)
	}
	sets := buildSets(tbl)
	if len(sets) != 2 || sets[0].Name != "block4" || sets[1].Name != "block6" {
		t.Fatalf("sets %+v", sets)
	}
	for _, s := range sets {
		if !s.HasTimeout || s.Size != 5000 || s.Interval || s.IsMap {
			t.Fatalf("set %s: %+v", s.Name, s)
		}
	}
	chain := buildChain(tbl)
	if chain.Name != "pre" || chain.Type != nftables.ChainTypeFilter ||
		*chain.Hooknum != *nftables.ChainHookPrerouting || *chain.Priority != -300 ||
		chain.Policy == nil || *chain.Policy != nftables.ChainPolicyAccept {
		t.Fatalf("chain %+v", chain)
	}
	rules, err := buildRules(tbl, chain, sets)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("want 2 rules, got %d", len(rules))
	}
	for i, r := range rules {
		verdicts := 0
		lookups := 0
		for _, e := range r.Exprs {
			switch v := e.(type) {
			case *expr.Verdict:
				verdicts++
				if v.Kind != expr.VerdictDrop {
					t.Fatalf("rule %d: verdict %v", i, v.Kind)
				}
			case *expr.Lookup:
				lookups++
				if v.Invert || v.SetName != sets[i].Name {
					t.Fatalf("rule %d: lookup %+v", i, v)
				}
			case *expr.Meta, *expr.Cmp, *expr.Payload:
			default:
				t.Fatalf("rule %d: unexpected expression %T", i, e)
			}
		}
		if verdicts != 1 || lookups != 1 {
			t.Fatalf("rule %d: %d verdicts, %d lookups", i, verdicts, lookups)
		}
		if _, ok := r.Exprs[len(r.Exprs)-1].(*expr.Verdict); !ok {
			t.Fatalf("rule %d: verdict is not last", i)
		}
	}
}
