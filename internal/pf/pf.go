// Package pf drives the agent's two pf tables on macOS through /dev/pf. It
// only ever adds and removes addresses in its own tables of its own anchor:
//
//	anchor "com.callisto.sec"     (loaded from /etc/pf.anchors/com.callisto.sec)
//	  table <callisto_sec4> persist
//	  table <callisto_sec6> persist
//	  block drop in quick inet  from <callisto_sec4> to any
//	  block drop in quick inet6 from <callisto_sec6> to any
//
// The rules are written by install.sh, never by the agent: the agent cannot
// load a ruleset, touch another anchor or another table. pf has no per-entry
// timeout, so the agent expires its blocks itself (KernelExpiry is false).
//
// This file holds the kernel ABI (XNU bsd/net/pfvar.h, 64-bit userland) so
// its layout is tested on every platform; the ioctls live in pf_darwin.go.
package pf

import (
	"errors"
	"net/netip"
)

// Anchor is the only anchor the agent writes to. Never configurable.
const Anchor = "com.callisto.sec"

// The agent's tables inside Anchor, one per address family.
const (
	Table4 = "callisto_sec4"
	Table6 = "callisto_sec6"
)

// ErrUnsupported is returned outside macOS.
var ErrUnsupported = errors.New("pf needs macOS")

// XNU sizes.
const (
	maxPathLen     = 1024 // MAXPATHLEN
	tableNameSize  = 32   // PF_TABLE_NAME_SIZE
	afInet         = 2    // AF_INET
	afInet6        = 30   // AF_INET6 on Darwin
	tflagPersist   = 0x01 // PFR_TFLAG_PERSIST
	tflagActive    = 0x04 // PFR_TFLAG_ACTIVE
	sizeofTable    = 1064
	sizeofAddr     = 20
	sizeofIocTable = 1104
)

// pfrTable is struct pfr_table.
type pfrTable struct {
	Anchor [maxPathLen]byte
	Name   [tableNameSize]byte
	Flags  uint32
	Fback  uint8
	_      [3]byte
}

// pfrAddr is struct pfr_addr.
type pfrAddr struct {
	Addr  [16]byte // in_addr or in6_addr
	AF    uint8
	Net   uint8 // prefix length
	Not   uint8
	Fback uint8
}

// pfiocTable is struct pfioc_table as a 64-bit process passes it (the
// buffer pointer is 8-byte aligned, and so is pfrio_esize).
type pfiocTable struct {
	Table   pfrTable
	Buffer  uint64
	Esize   int32
	Size    int32
	Size2   int32
	Nadd    int32
	Ndel    int32
	Nchange int32
	Flags   int32
	Ticket  uint32
}

// ioctl request numbers: _IO / _IOWR('D', n, struct pfioc_table).
const (
	iocVoid  = 0x20000000
	iocInOut = 0xC0000000
)

func iowr(n, size uint32) uint32 { return iocInOut | (size&0x1fff)<<16 | 'D'<<8 | n }

var (
	diocStart      = uint32(iocVoid | 'D'<<8 | 1)
	diocRAddTables = iowr(61, sizeofIocTable)
	diocRDelTables = iowr(62, sizeofIocTable)
	diocRGetTables = iowr(63, sizeofIocTable)
	diocRClrAddrs  = iowr(66, sizeofIocTable)
	diocRAddAddrs  = iowr(67, sizeofIocTable)
	diocRDelAddrs  = iowr(68, sizeofIocTable)
)

// table returns the pfr_table of one of the agent's tables.
func table(name string) pfrTable {
	var t pfrTable
	copy(t.Anchor[:], Anchor)
	copy(t.Name[:], name)
	return t
}

// tableFor returns the table and the pfr_addr of ip (a host address).
func tableFor(ip netip.Addr) (string, pfrAddr) {
	ip = ip.Unmap().WithZone("")
	var a pfrAddr
	if ip.Is4() {
		b := ip.As4()
		copy(a.Addr[:], b[:])
		a.AF, a.Net = afInet, 32
		return Table4, a
	}
	b := ip.As16()
	copy(a.Addr[:], b[:])
	a.AF, a.Net = afInet6, 128
	return Table6, a
}

// cstring reads a NUL-terminated name.
func cstring(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// complete reports whether both tables are listed active in tables.
func complete(tables []pfrTable) bool {
	found := map[string]bool{}
	for _, t := range tables {
		if cstring(t.Anchor[:]) == Anchor && t.Flags&tflagActive != 0 {
			found[cstring(t.Name[:])] = true
		}
	}
	return found[Table4] && found[Table6]
}
