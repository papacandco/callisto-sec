package denylist

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// ManagementReader reads the management sets of table inet callisto.
// tablePresent is false when the table does not exist.
type ManagementReader interface {
	Management() (prefixes []netip.Prefix, tablePresent bool, err error)
}

// Sources says where Snapshot reads the machine's addresses from. Every
// path is optional; a missing file contributes nothing.
type Sources struct {
	ResolvConf               []string // /etc/resolv.conf, /run/systemd/resolve/resolv.conf
	ProcRoute, ProcIPv6Route string   // /proc/net/route, /proc/net/ipv6_route
	Endpoint                 []netip.Addr
	Nft                      ManagementReader
	// System returns the gateways and name servers an OS API knows of
	// (routing table on macOS, adapters on Windows); nil on Linux.
	System func() (gateways, nameservers []netip.Addr)
}

// Snapshot builds an Env from the machine. It only reads files and the
// interface list; it never fails, but an unreadable management set makes
// every block refused (Env.ManagementUnreadable).
func Snapshot(s Sources) Env {
	var env Env
	env.Interfaces = interfaceAddrs()
	if s.ProcRoute != "" {
		gw, _ := parseProcRoute(s.ProcRoute)
		env.Gateways = append(env.Gateways, gw...)
	}
	if s.ProcIPv6Route != "" {
		gw, _ := parseProcIPv6Route(s.ProcIPv6Route)
		env.Gateways = append(env.Gateways, gw...)
	}
	for _, path := range s.ResolvConf {
		ns, _ := parseResolvConf(path)
		env.Nameservers = append(env.Nameservers, ns...)
	}
	if s.System != nil {
		gw, ns := s.System()
		env.Gateways = append(env.Gateways, gw...)
		env.Nameservers = append(env.Nameservers, ns...)
	}
	env.Endpoint = append(env.Endpoint, s.Endpoint...)
	if s.Nft != nil {
		prefixes, present, err := s.Nft.Management()
		switch {
		case err != nil && present:
			env.ManagementUnreadable = true
		case err == nil:
			env.Management = prefixes
		}
	}
	return env
}

func interfaceAddrs() []netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, addr.Unmap())
			}
		}
	}
	return out
}

// rtfGateway is RTF_GATEWAY from <linux/route.h>.
const rtfGateway = 0x2

// parseProcRoute returns every gateway of /proc/net/route (the default
// gateways and those of static routes: all are vital to the machine).
// Addresses are in host byte order; Linux on amd64 and arm64 is little-endian.
func parseProcRoute(path string) ([]netip.Addr, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ignoreMissing(err)
	}
	defer f.Close()
	var out []netip.Addr
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue // header
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&rtfGateway == 0 {
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], binary.LittleEndian.Uint32(raw))
		addr := netip.AddrFrom4(b)
		if !addr.IsUnspecified() {
			out = appendUnique(out, addr)
		}
	}
	return out, sc.Err()
}

// parseProcIPv6Route returns every non-zero next hop of /proc/net/ipv6_route.
func parseProcIPv6Route(path string) ([]netip.Addr, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ignoreMissing(err)
	}
	defer f.Close()
	var out []netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		raw, err := hex.DecodeString(fields[4])
		if err != nil || len(raw) != 16 {
			continue
		}
		addr := netip.AddrFrom16([16]byte(raw))
		if !addr.IsUnspecified() {
			out = appendUnique(out, addr)
		}
	}
	return out, sc.Err()
}

// parseResolvConf returns the nameserver addresses of a resolv.conf, zones
// removed.
func parseResolvConf(path string) ([]netip.Addr, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ignoreMissing(err)
	}
	defer f.Close()
	var out []netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		out = appendUnique(out, addr.WithZone("").Unmap())
	}
	return out, sc.Err()
}

func appendUnique(list []netip.Addr, a netip.Addr) []netip.Addr {
	for _, x := range list {
		if x == a {
			return list
		}
	}
	return append(list, a)
}

func ignoreMissing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
