// Package denylist decides which addresses the agent never blocks, whatever
// a signed command says. It is the last of the three deny lists (app, signer,
// agent) and the only one that knows the machine it runs on.
//
// Established SSH peers are deliberately NOT protected: an attacker whose
// brute force succeeded is an established SSH peer, and it is the case most
// worth blocking. Operators are protected by the member IP check of the
// signer and by the management ranges.
package denylist

import "net/netip"

// Env is what the agent knows about the machine at one point in time.
type Env struct {
	Interfaces, Gateways, Nameservers, Endpoint []netip.Addr
	// Management holds the elements of the mgmt4/mgmt6 sets of the Callisto
	// firewall table (table inet callisto), when that table exists.
	Management []netip.Prefix
	// ManagementUnreadable is set when table inet callisto exists but its
	// management sets cannot be read: every block is then refused.
	ManagementUnreadable bool
}

type namedPrefix struct {
	reason string
	prefix netip.Prefix
}

// staticClasses is checked in order after the mapped, unspecified, loopback,
// broadcast, multicast and link-local tests.
var staticClasses = []namedPrefix{
	{"private", netip.MustParsePrefix("10.0.0.0/8")},
	{"private", netip.MustParsePrefix("172.16.0.0/12")},
	{"private", netip.MustParsePrefix("192.168.0.0/16")},
	{"unique_local", netip.MustParsePrefix("fc00::/7")},
	{"cgnat", netip.MustParsePrefix("100.64.0.0/10")},
	{"reserved", netip.MustParsePrefix("0.0.0.0/8")},
}

var broadcast = netip.MustParseAddr("255.255.255.255")

// Check returns ("", true) when ip may be blocked, or the reason it may not.
// Reasons: invalid loopback private link_local cgnat multicast unspecified
// reserved broadcast unique_local mapped interface gateway nameserver
// endpoint management mgmt_unreadable.
func Check(ip netip.Addr, env Env) (reason string, ok bool) {
	if !ip.IsValid() {
		return "invalid", false
	}
	ip = ip.WithZone("")
	switch {
	case ip.Is4In6():
		return "mapped", false
	case ip.IsUnspecified():
		return "unspecified", false
	case ip.IsLoopback():
		return "loopback", false
	case ip == broadcast:
		return "broadcast", false
	case ip.IsMulticast():
		return "multicast", false
	case ip.IsLinkLocalUnicast():
		return "link_local", false
	}
	for _, c := range staticClasses {
		if c.prefix.Contains(ip) {
			return c.reason, false
		}
	}
	if env.ManagementUnreadable {
		return "mgmt_unreadable", false
	}
	if contains(env.Interfaces, ip) {
		return "interface", false
	}
	if contains(env.Gateways, ip) {
		return "gateway", false
	}
	if contains(env.Nameservers, ip) {
		return "nameserver", false
	}
	if contains(env.Endpoint, ip) {
		return "endpoint", false
	}
	for _, p := range env.Management {
		if p.Contains(ip) {
			return "management", false
		}
	}
	return "", true
}

func contains(list []netip.Addr, ip netip.Addr) bool {
	for _, a := range list {
		if a.WithZone("").Unmap() == ip {
			return true
		}
	}
	return false
}
