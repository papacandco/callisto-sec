package wfp

import (
	"net/netip"
	"testing"
)

func TestRuleIDIsStablePerAddress(t *testing.T) {
	a := netip.MustParseAddr("203.0.113.7")
	if first, second := RuleID(a), RuleID(a); first != second {
		t.Fatal("rule id changes between calls")
	}
	if RuleID(a) != RuleID(netip.MustParseAddr("::ffff:203.0.113.7")) {
		t.Fatal("mapped address gets another filter")
	}
	v6 := netip.MustParseAddr("2001:db8::1")
	if RuleID(v6) != RuleID(netip.MustParseAddr("2001:db8::1%eth0")) {
		t.Fatal("zone changes the filter")
	}
	if RuleID(a) == RuleID(netip.MustParseAddr("203.0.113.8")) || RuleID(a) == RuleID(v6) {
		t.Fatal("two addresses share a filter")
	}
}

func TestRuleIDIsAWellFormedGUID(t *testing.T) {
	g := RuleID(netip.MustParseAddr("198.51.100.1"))
	if g.Data3>>12 != 5 {
		t.Fatalf("version nibble %x", g.Data3>>12)
	}
	if g.Data4[0]&0xc0 != 0x80 {
		t.Fatalf("variant bits %x", g.Data4[0])
	}
	if g == ProviderID || g == SublayerID {
		t.Fatal("rule id collides with a fixed object")
	}
}

func TestFixedObjectsAreDistinct(t *testing.T) {
	if ProviderID == (GUID{}) || SublayerID == (GUID{}) || ProviderID == SublayerID {
		t.Fatal("provider and sublayer ids must be distinct and non-zero")
	}
}
