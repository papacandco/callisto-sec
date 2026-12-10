//go:build nftint && linux

// Integration tests: they create and delete nftables tables in the kernel.
// Run them ONLY in CI or in a throwaway network namespace:
//
//	sudo unshare -n env "PATH=$PATH" go test -tags nftint ./internal/nft/
package nft

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/nftables"
)

func isolated(t *testing.T) *Netlink {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifaces {
		if i.Name != "lo" {
			t.Fatalf("refusing to run: interface %q present, this is not a fresh network namespace (use sudo unshare -n)", i.Name)
		}
	}
	fw, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fw.Delete(); deleteCallisto(t) })
	return fw
}

func elements(t *testing.T, name string) []nftables.SetElement {
	t.Helper()
	c, _ := nftables.New()
	s, err := c.GetSetByName(table(), name)
	if err != nil {
		t.Fatal(err)
	}
	els, err := c.GetSetElements(s)
	if err != nil {
		t.Fatal(err)
	}
	return els
}

func TestEnsureBlockUnblockDelete(t *testing.T) {
	fw := isolated(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	if ok, err := fw.Exists(); err != nil || !ok {
		t.Fatalf("Exists after Ensure: %v %v", ok, err)
	}
	if err := fw.Ensure(); err != nil { // idempotent
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.7")
	if err := fw.Block(ip, 60*time.Second); err != nil {
		t.Fatal(err)
	}
	els := elements(t, "block4")
	if len(els) != 1 || els[0].Timeout == 0 {
		t.Fatalf("elements %+v", els)
	}
	if err := fw.Block(netip.MustParseAddr("2001:db8::7"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if removed, err := fw.Unblock(ip); err != nil || !removed {
		t.Fatalf("Unblock: %v %v", removed, err)
	}
	if removed, err := fw.Unblock(ip); err != nil || removed {
		t.Fatalf("second Unblock: %v %v", removed, err)
	}
	if err := fw.Delete(); err != nil {
		t.Fatal(err)
	}
	if ok, err := fw.Exists(); err != nil || ok {
		t.Fatalf("Exists after Delete: %v %v", ok, err)
	}
	if err := fw.Delete(); err != nil { // absent → nil
		t.Fatal(err)
	}
}

func TestBlockRefreshesTheTimeout(t *testing.T) {
	fw := isolated(t)
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.8")
	if err := fw.Block(ip, 60*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := fw.Block(ip, time.Hour); err != nil {
		t.Fatal(err)
	}
	els := elements(t, "block4")
	if len(els) != 1 || els[0].Timeout < 59*time.Minute {
		t.Fatalf("timeout not refreshed: %+v", els)
	}
}

func createCallisto(t *testing.T, mgmt4 []nftables.SetElement) {
	t.Helper()
	c, _ := nftables.New()
	tbl := c.AddTable(&nftables.Table{Name: "callisto", Family: nftables.TableFamilyINet})
	s4 := &nftables.Set{Table: tbl, Name: "mgmt4", KeyType: nftables.TypeIPAddr, Interval: true}
	if err := c.AddSet(s4, mgmt4); err != nil {
		t.Fatal(err)
	}
	s6 := &nftables.Set{Table: tbl, Name: "mgmt6", KeyType: nftables.TypeIP6Addr, Interval: true}
	if err := c.AddSet(s6, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
}

func deleteCallisto(t *testing.T) {
	c, _ := nftables.New()
	tables, _ := c.ListTablesOfFamily(nftables.TableFamilyINet)
	for _, tb := range tables {
		if tb.Name == "callisto" {
			c.DelTable(tb)
			_ = c.Flush()
		}
	}
}

func mgmtRange(a, b string) []nftables.SetElement {
	return []nftables.SetElement{
		{Key: netip.MustParseAddr(a).AsSlice()},
		{Key: netip.MustParseAddr(b).AsSlice(), IntervalEnd: true},
	}
}

func TestOtherTablesUntouched(t *testing.T) {
	fw := isolated(t)
	createCallisto(t, mgmtRange("41.0.0.0", "41.1.0.0"))
	if err := fw.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := fw.Delete(); err != nil {
		t.Fatal(err)
	}
	prefixes, present, err := fw.Management()
	if err != nil || !present || len(prefixes) != 1 || prefixes[0] != netip.MustParsePrefix("41.0.0.0/16") {
		t.Fatalf("table inet callisto changed: %v %v %v", prefixes, present, err)
	}
}

func TestManagementReadsSets(t *testing.T) {
	fw := isolated(t)
	if prefixes, present, err := fw.Management(); err != nil || present || prefixes != nil {
		t.Fatalf("absent table: %v %v %v", prefixes, present, err)
	}
	createCallisto(t, mgmtRange("41.0.0.0", "41.1.0.0"))
	prefixes, present, err := fw.Management()
	if err != nil || !present || len(prefixes) != 1 || prefixes[0] != netip.MustParsePrefix("41.0.0.0/16") {
		t.Fatalf("got %v %v %v", prefixes, present, err)
	}
}
