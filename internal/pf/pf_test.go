package pf

import (
	"net/netip"
	"testing"
	"unsafe"
)

// The ioctl number encodes the size of struct pfioc_table: a wrong layout
// is ENOTTY on every call, so the layout is pinned here on every platform.
func TestKernelLayout(t *testing.T) {
	if got := unsafe.Sizeof(pfrTable{}); got != sizeofTable {
		t.Fatalf("pfr_table: %d bytes, want %d", got, sizeofTable)
	}
	if got := unsafe.Sizeof(pfrAddr{}); got != sizeofAddr {
		t.Fatalf("pfr_addr: %d bytes, want %d", got, sizeofAddr)
	}
	var io pfiocTable
	if got := unsafe.Sizeof(io); got != sizeofIocTable {
		t.Fatalf("pfioc_table: %d bytes, want %d", got, sizeofIocTable)
	}
	for name, c := range map[string]struct{ got, want uintptr }{
		"pfrio_buffer": {unsafe.Offsetof(io.Buffer), 1064},
		"pfrio_esize":  {unsafe.Offsetof(io.Esize), 1072},
		"pfrio_ndel":   {unsafe.Offsetof(io.Ndel), 1088},
		"pfrio_ticket": {unsafe.Offsetof(io.Ticket), 1100},
	} {
		if c.got != c.want {
			t.Errorf("%s at %d, want %d", name, c.got, c.want)
		}
	}
}

func TestIoctlNumbers(t *testing.T) {
	for name, c := range map[string]struct{ got, want uint32 }{
		"DIOCSTART":      {diocStart, 0x20004401},
		"DIOCRADDTABLES": {diocRAddTables, 0xC450443D},
		"DIOCRDELTABLES": {diocRDelTables, 0xC450443E},
		"DIOCRGETTABLES": {diocRGetTables, 0xC450443F},
		"DIOCRCLRADDRS":  {diocRClrAddrs, 0xC4504442},
		"DIOCRADDADDRS":  {diocRAddAddrs, 0xC4504443},
		"DIOCRDELADDRS":  {diocRDelAddrs, 0xC4504444},
	} {
		if c.got != c.want {
			t.Errorf("%s = %#x, want %#x", name, c.got, c.want)
		}
	}
}

func TestTableForPicksTheFamilyTable(t *testing.T) {
	name, a := tableFor(netip.MustParseAddr("203.0.113.7"))
	if name != Table4 || a.AF != afInet || a.Net != 32 || [4]byte(a.Addr[:4]) != [4]byte{203, 0, 113, 7} {
		t.Fatalf("v4: %s %+v", name, a)
	}
	if a.Addr[4] != 0 || a.Not != 0 {
		t.Fatalf("v4 tail not zero: %+v", a)
	}
	if name, _ = tableFor(netip.MustParseAddr("::ffff:203.0.113.7")); name != Table4 {
		t.Fatalf("mapped v4 went to %s", name)
	}
	name, a = tableFor(netip.MustParseAddr("2001:db8::1%eth0"))
	if name != Table6 || a.AF != afInet6 || a.Net != 128 || a.Addr[0] != 0x20 || a.Addr[15] != 1 {
		t.Fatalf("v6: %s %+v", name, a)
	}
}

func TestTableNamesFitTheKernel(t *testing.T) {
	tb := table(Table4)
	if cstring(tb.Anchor[:]) != Anchor || cstring(tb.Name[:]) != Table4 {
		t.Fatalf("table: %q %q", cstring(tb.Anchor[:]), cstring(tb.Name[:]))
	}
	for _, n := range []string{Table4, Table6} {
		if len(n) >= tableNameSize {
			t.Fatalf("%s does not fit PF_TABLE_NAME_SIZE", n)
		}
	}
}

func TestCompleteNeedsBothActiveTablesOfTheAnchor(t *testing.T) {
	active := func(name string) pfrTable {
		tb := table(name)
		tb.Flags = tflagActive | tflagPersist
		return tb
	}
	if !complete([]pfrTable{active(Table4), active(Table6)}) {
		t.Fatal("both active tables not complete")
	}
	if complete([]pfrTable{active(Table4)}) {
		t.Fatal("one table counted complete")
	}
	if complete([]pfrTable{active(Table4), table(Table6)}) {
		t.Fatal("inactive table counted")
	}
	other := active(Table6)
	other.Anchor = [maxPathLen]byte{}
	copy(other.Anchor[:], "com.apple")
	if complete([]pfrTable{active(Table4), other}) {
		t.Fatal("table of another anchor counted")
	}
}
