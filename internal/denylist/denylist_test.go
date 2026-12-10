package denylist

import (
	"net/netip"
	"testing"
)

func TestStaticClasses(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":        "loopback",
		"10.1.2.3":         "private",
		"172.16.0.1":       "private",
		"192.168.1.1":      "private",
		"169.254.1.1":      "link_local",
		"100.64.0.1":       "cgnat",
		"224.0.0.1":        "multicast",
		"0.0.0.1":          "reserved",
		"0.0.0.0":          "unspecified",
		"255.255.255.255":  "broadcast",
		"::1":              "loopback",
		"::":               "unspecified",
		"fc00::1":          "unique_local",
		"fe80::1":          "link_local",
		"ff02::1":          "multicast",
		"::ffff:1.2.3.4":   "mapped",
		"::ffff:127.0.0.1": "mapped",
	}
	for s, want := range cases {
		reason, ok := Check(netip.MustParseAddr(s), Env{})
		if ok || reason != want {
			t.Errorf("%s: got (%q, %v), want (%q, false)", s, reason, ok, want)
		}
	}
	for _, s := range []string{"203.0.113.7", "2001:db8::1", "41.0.3.4"} {
		if reason, ok := Check(netip.MustParseAddr(s), Env{}); !ok {
			t.Errorf("%s refused: %q", s, reason)
		}
	}
	if reason, ok := Check(netip.Addr{}, Env{}); ok || reason != "invalid" {
		t.Errorf("zero address: got (%q, %v)", reason, ok)
	}
}

func TestMachineAddresses(t *testing.T) {
	env := Env{
		Interfaces:  []netip.Addr{netip.MustParseAddr("198.51.100.10")},
		Gateways:    []netip.Addr{netip.MustParseAddr("198.51.100.1")},
		Nameservers: []netip.Addr{netip.MustParseAddr("9.9.9.9")},
		Endpoint:    []netip.Addr{netip.MustParseAddr("192.0.2.50"), netip.MustParseAddr("2001:db8::50")},
	}
	cases := map[string]string{
		"198.51.100.10": "interface",
		"198.51.100.1":  "gateway",
		"9.9.9.9":       "nameserver",
		"192.0.2.50":    "endpoint",
		"2001:db8::50":  "endpoint",
	}
	for s, want := range cases {
		reason, ok := Check(netip.MustParseAddr(s), env)
		if ok || reason != want {
			t.Errorf("%s: got (%q, %v), want (%q, false)", s, reason, ok, want)
		}
	}
	if reason, ok := Check(netip.MustParseAddr("203.0.113.7"), env); !ok {
		t.Errorf("203.0.113.7 refused: %q", reason)
	}
}

func TestMachineAddressesIgnoreZones(t *testing.T) {
	env := Env{Interfaces: []netip.Addr{netip.MustParseAddr("2001:db8::10%eth0")}}
	if reason, ok := Check(netip.MustParseAddr("2001:db8::10"), env); ok || reason != "interface" {
		t.Errorf("got (%q, %v), want interface", reason, ok)
	}
}

func TestManagementPrefixes(t *testing.T) {
	env := Env{Management: []netip.Prefix{netip.MustParsePrefix("41.0.0.0/16"), netip.MustParsePrefix("2001:db8:aa::/48")}}
	for _, s := range []string{"41.0.3.4", "2001:db8:aa::9"} {
		reason, ok := Check(netip.MustParseAddr(s), env)
		if ok || reason != "management" {
			t.Errorf("%s: got (%q, %v), want management", s, reason, ok)
		}
	}
	if reason, ok := Check(netip.MustParseAddr("41.1.3.4"), env); !ok {
		t.Errorf("41.1.3.4 refused: %q", reason)
	}
}

func TestUnreadableManagementSetsRefuseEverything(t *testing.T) {
	env := Env{ManagementUnreadable: true}
	for _, s := range []string{"203.0.113.7", "2001:db8::1"} {
		reason, ok := Check(netip.MustParseAddr(s), env)
		if ok || reason != "mgmt_unreadable" {
			t.Errorf("%s: got (%q, %v), want mgmt_unreadable", s, reason, ok)
		}
	}
}
