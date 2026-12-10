package denylist

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseProcRoute(t *testing.T) {
	got, err := parseProcRoute(filepath.Join("testdata", "route"))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("192.168.1.1")}
	if !slices.Equal(got, want) {
		t.Fatalf("ipv4 gateways: got %v, want %v", got, want)
	}

	got, err = parseProcIPv6Route(filepath.Join("testdata", "ipv6_route"))
	if err != nil {
		t.Fatal(err)
	}
	want = []netip.Addr{netip.MustParseAddr("2001:db8::fe")}
	if !slices.Equal(got, want) {
		t.Fatalf("ipv6 gateways: got %v, want %v", got, want)
	}
}

func TestParseResolvConf(t *testing.T) {
	got, err := parseResolvConf(filepath.Join("testdata", "resolv.conf"))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("fe80::1")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

type fakeMgmt struct {
	prefixes []netip.Prefix
	present  bool
	err      error
}

func (f fakeMgmt) Management() ([]netip.Prefix, bool, error) { return f.prefixes, f.present, f.err }

func TestSnapshotReadsEverySource(t *testing.T) {
	env := Snapshot(Sources{
		ResolvConf:    []string{filepath.Join("testdata", "resolv.conf"), filepath.Join("testdata", "missing")},
		ProcRoute:     filepath.Join("testdata", "route"),
		ProcIPv6Route: filepath.Join("testdata", "ipv6_route"),
		Endpoint:      []netip.Addr{netip.MustParseAddr("192.0.2.50")},
		Nft:           fakeMgmt{prefixes: []netip.Prefix{netip.MustParsePrefix("41.0.0.0/16")}, present: true},
	})
	if !slices.Contains(env.Gateways, netip.MustParseAddr("192.168.1.1")) || !slices.Contains(env.Gateways, netip.MustParseAddr("2001:db8::fe")) {
		t.Errorf("gateways: %v", env.Gateways)
	}
	if !slices.Contains(env.Nameservers, netip.MustParseAddr("1.1.1.1")) {
		t.Errorf("nameservers: %v", env.Nameservers)
	}
	if len(env.Endpoint) != 1 || len(env.Management) != 1 || env.ManagementUnreadable {
		t.Errorf("endpoint %v, management %v, unreadable %v", env.Endpoint, env.Management, env.ManagementUnreadable)
	}
	if !slices.Contains(env.Interfaces, netip.MustParseAddr("127.0.0.1")) && !slices.Contains(env.Interfaces, netip.MustParseAddr("::1")) {
		t.Errorf("loopback interface address missing from %v", env.Interfaces)
	}
}

func TestSnapshotFlagsUnreadableManagement(t *testing.T) {
	env := Snapshot(Sources{Nft: fakeMgmt{present: true, err: errors.New("netlink: bad set")}})
	if !env.ManagementUnreadable {
		t.Fatal("present table with an unreadable set must be flagged")
	}
	env = Snapshot(Sources{Nft: fakeMgmt{present: false}})
	if env.ManagementUnreadable || len(env.Management) != 0 {
		t.Fatal("absent table: nothing to protect, nothing unreadable")
	}
}
