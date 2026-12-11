//go:build darwin

package denylist

import (
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

// DefaultSources returns the sources of a macOS host: resolv.conf (kept in
// sync by configd) and the gateways of the routing table.
func DefaultSources() Sources {
	return Sources{
		ResolvConf: []string{"/etc/resolv.conf", "/var/run/resolv.conf"},
		System:     routeGateways,
	}
}

// routeGateways returns the gateway of every route that has one.
func routeGateways() (gateways, _ []netip.Addr) {
	rib, err := route.FetchRIB(syscall.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, nil
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, nil
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&syscall.RTF_GATEWAY == 0 || len(rm.Addrs) <= syscall.RTAX_GATEWAY {
			continue
		}
		switch a := rm.Addrs[syscall.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			gateways = append(gateways, netip.AddrFrom4(a.IP))
		case *route.Inet6Addr:
			gateways = append(gateways, netip.AddrFrom16(a.IP).Unmap())
		}
	}
	return gateways, nil
}
