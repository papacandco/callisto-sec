//go:build pfint && darwin

// Integration tests: they enable pf and write the agent's tables in the
// kernel. Run them ONLY on a disposable CI runner (.github/workflows/fwint.yml),
// as root, with CALLISTO_SEC_FWINT=1:
//
//	go test -c -tags pfint -o pf.test ./internal/pf/ && sudo CALLISTO_SEC_FWINT=1 ./pf.test -test.v
package pf

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

var diocRGetAddrs = iowr(70, sizeofIocTable)

func live(t *testing.T) *PF {
	t.Helper()
	if os.Getenv("CALLISTO_SEC_FWINT") != "1" {
		t.Skip("CALLISTO_SEC_FWINT=1 not set: refusing to touch pf outside CI")
	}
	p, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Delete() })
	return p
}

// addresses reads a table back from the kernel (DIOCRGETADDRS).
func addresses(t *testing.T, p *PF, name string) []netip.Addr {
	t.Helper()
	buf := make([]pfrAddr, 64)
	io := pfiocTable{Table: table(name)}
	if err := p.tableIoctl(diocRGetAddrs, &io, unsafe.Pointer(&buf[0]), sizeofAddr, len(buf)); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		t.Fatalf("get addrs %s: %v", name, err)
	}
	var out []netip.Addr
	for _, a := range buf[:io.Size] {
		switch a.AF {
		case afInet:
			out = append(out, netip.AddrFrom4([4]byte(a.Addr[:4])))
		case afInet6:
			out = append(out, netip.AddrFrom16(a.Addr))
		}
	}
	return out
}

func has(list []netip.Addr, ip netip.Addr) bool {
	for _, a := range list {
		if a == ip {
			return true
		}
	}
	return false
}

func TestRoundTrip(t *testing.T) {
	p := live(t)
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.Exists(); err != nil || !ok {
		t.Fatalf("Exists after Ensure: %v %v", ok, err)
	}
	v4, v6 := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")
	for _, ip := range []netip.Addr{v4, v6} {
		if err := p.Block(ip, time.Hour); err != nil {
			t.Fatalf("Block %s: %v", ip, err)
		}
		if err := p.Block(ip, time.Hour); err != nil {
			t.Fatalf("second Block %s: %v", ip, err)
		}
	}
	if got := addresses(t, p, Table4); len(got) != 1 || !has(got, v4) {
		t.Fatalf("%s holds %v", Table4, got)
	}
	if got := addresses(t, p, Table6); len(got) != 1 || !has(got, v6) {
		t.Fatalf("%s holds %v", Table6, got)
	}
	if removed, err := p.Unblock(v4); err != nil || !removed {
		t.Fatalf("Unblock: %v %v", removed, err)
	}
	if removed, err := p.Unblock(v4); err != nil || removed {
		t.Fatalf("second Unblock: %v %v", removed, err)
	}
	if err := p.Delete(); err != nil {
		t.Fatal(err)
	}
	if ok, err := p.Exists(); err != nil || ok {
		t.Fatalf("Exists after Delete: %v %v", ok, err)
	}
	if err := p.Delete(); err != nil {
		t.Fatalf("Delete twice: %v", err)
	}
	if removed, err := p.Unblock(v6); err != nil || removed {
		t.Fatalf("Unblock without a table: %v %v", removed, err)
	}
}

// TestBlockDropsTraffic needs the anchor's rules loaded in the main ruleset
// and 127.0.0.2 aliased on lo0 (the workflow does both): a TCP connection
// from 127.0.0.2 works, is dropped once 127.0.0.2 is blocked, and works
// again once it is unblocked.
func TestBlockDropsTraffic(t *testing.T) {
	p := live(t)
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	src := netip.MustParseAddr("127.0.0.2")
	dial := func() error {
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: src.AsSlice()}}
		c, err := d.Dial("tcp4", ln.Addr().String())
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("before the block: %v (is 127.0.0.2 aliased on lo0?)", err)
	}
	if err := p.Block(src, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := dial(); err == nil {
		t.Fatal("connection from a blocked source went through: are the anchor rules loaded?")
	}
	if _, err := p.Unblock(src); err != nil {
		t.Fatal(err)
	}
	if err := dial(); err != nil {
		t.Fatalf("after the unblock: %v", err)
	}
}
