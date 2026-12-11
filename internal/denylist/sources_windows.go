//go:build windows

package denylist

import (
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultSources returns the sources of a Windows host: the gateways and
// DNS servers of every adapter.
func DefaultSources() Sources {
	return Sources{System: adapterAddrs}
}

// adapterAddrs reads GetAdaptersAddresses (with gateways).
func adapterAddrs() (gateways, nameservers []netip.Addr) {
	size := uint32(16 << 10)
	var buf []byte
	for range 4 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			return nil, nil
		}
		buf = nil
	}
	if buf == nil {
		return nil, nil
	}
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		for g := aa.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := sockaddrIP(g.Address); ok {
				gateways = append(gateways, ip)
			}
		}
		for d := aa.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip, ok := sockaddrIP(d.Address); ok {
				nameservers = append(nameservers, ip)
			}
		}
	}
	return gateways, nameservers
}

func sockaddrIP(sa windows.SocketAddress) (netip.Addr, bool) {
	if sa.Sockaddr == nil {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(sa.IP())
	return ip.Unmap(), ok
}
