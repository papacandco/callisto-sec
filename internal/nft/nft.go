// Package nft manages the agent's own nftables table, table inet callisto_sec,
// over netlink. It never runs `flush ruleset`, never writes to another table,
// and only ever installs drop rules under an accept policy:
//
//	table inet callisto_sec {
//	  set block4 { type ipv4_addr; flags timeout; size 5000; }
//	  set block6 { type ipv6_addr; flags timeout; size 5000; }
//	  chain pre { type filter hook prerouting priority -300; policy accept;
//	              ip saddr @block4 drop
//	              ip6 saddr @block6 drop }
//	}
//
// It also reads, without ever writing, the management sets mgmt4/mgmt6 of
// the Callisto firewall table (table inet callisto).
package nft

import (
	"errors"
	"net/netip"
	"sort"
	"time"
)

// Table is the only table the agent writes to (family inet). Never
// configurable.
const Table = "callisto_sec"

// SetSize is the kernel size of block4/block6. It equals the compiled
// ceiling of active blocks of the agent so the kernel never refuses before
// the agent does.
const SetSize = 5000

// ManagementTable holds the sets mgmt4/mgmt6 the agent reads (never writes).
const ManagementTable = "callisto"

// ErrUnsupported is returned on systems without nftables (anything but Linux).
var ErrUnsupported = errors.New("nftables needs Linux")

// Firewall is what the agent needs from the system firewall: nftables on
// Linux, pf on macOS, WFP on Windows.
type Firewall interface {
	// KernelExpiry reports whether each blocked address carries its own
	// timeout in the kernel (nftables). Without it (pf, WFP) the agent
	// removes expired addresses itself, empties its table at start, and
	// drains instead of exiting on a revocation.
	KernelExpiry() bool
	// Ensure creates the table, its sets and its chain if any is missing.
	Ensure() error
	// Exists reports whether the table is present and complete.
	Exists() (bool, error)
	// Block adds ip for ttl, refreshing the timeout when already present.
	Block(ip netip.Addr, ttl time.Duration) error
	// Unblock removes ip; absent → (false, nil).
	Unblock(ip netip.Addr) (removed bool, err error)
	// Delete removes this table and nothing else; absent → nil.
	Delete() error
	// Management reads mgmt4/mgmt6 of table inet callisto
	// (implements denylist.ManagementReader).
	Management() ([]netip.Prefix, bool, error)
}

// SetSpec describes one set of the table.
type SetSpec struct {
	Name, KeyType string
	Size          int
	Timeout       bool
}

// RuleSpec describes one rule of the chain: "<family> saddr @<set> <verdict>".
type RuleSpec struct {
	Family, Set, Verdict string
}

// ChainSpec describes the only chain of the table.
type ChainSpec struct {
	Name, Type, Hook string
	Priority         int
	Policy           string
	Rules            []RuleSpec
}

// Sets and Pre are the whole content of the table. The netlink code builds
// its objects from them and refuses any verdict other than drop.
var (
	Sets = []SetSpec{
		{Name: "block4", KeyType: "ipv4_addr", Size: SetSize, Timeout: true},
		{Name: "block6", KeyType: "ipv6_addr", Size: SetSize, Timeout: true},
	}
	Pre = ChainSpec{
		Name: "pre", Type: "filter", Hook: "prerouting", Priority: -300, Policy: "accept",
		Rules: []RuleSpec{
			{Family: "ip", Set: "block4", Verdict: "drop"},
			{Family: "ip6", Set: "block6", Verdict: "drop"},
		},
	}
)

// element is one decoded element of a management set.
type element struct {
	key netip.Addr
	end bool // interval end marker (exclusive)
}

// intervalToPrefixes turns the elements of an interval set, in any order,
// into prefixes. A range without an end marker runs to the top of the
// address space.
func intervalToPrefixes(elems []element) []netip.Prefix {
	sorted := append([]element(nil), elems...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if c := sorted[i].key.Compare(sorted[j].key); c != 0 {
			return c < 0
		}
		return sorted[i].end && !sorted[j].end // an end closes before a start opens
	})
	var out []netip.Prefix
	var open netip.Addr
	for _, e := range sorted {
		switch {
		case !e.end && !open.IsValid():
			open = e.key
		case e.end && open.IsValid():
			out = append(out, rangeToPrefixes(open, e.key)...)
			open = netip.Addr{}
		}
	}
	if open.IsValid() {
		out = append(out, rangeToPrefixes(open, netip.Addr{})...)
	}
	return out
}

// rangeToPrefixes returns the smallest list of prefixes covering
// [start, end). A zero end means up to the last address of the family.
func rangeToPrefixes(start, end netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	cur := start
	for cur.IsValid() {
		if end.IsValid() && cur.Compare(end) >= 0 {
			break
		}
		var chosen netip.Prefix
		for bits := 0; bits <= cur.BitLen(); bits++ {
			p := netip.PrefixFrom(cur, bits)
			if p.Masked().Addr() != cur {
				continue
			}
			if end.IsValid() && lastAddr(p).Compare(end) >= 0 {
				continue
			}
			chosen = p
			break
		}
		if !chosen.IsValid() {
			break
		}
		out = append(out, chosen)
		cur = lastAddr(chosen).Next() // zero after the last address
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	if a.Is4() {
		b := a.As4()
		for i := p.Bits(); i < 32; i++ {
			b[i/8] |= 1 << (7 - i%8)
		}
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	for i := p.Bits(); i < 128; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom16(b)
}
