//go:build linux

package nft

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// Netlink is the Firewall backed by the kernel's nf_tables over netlink.
// Each call opens a short-lived netlink socket.
type Netlink struct {
	mu sync.Mutex
}

var _ Firewall = (*Netlink)(nil)

// New returns the netlink firewall.
func New() (*Netlink, error) {
	return &Netlink{}, nil
}

// table is the only table object any write in this package uses.
func table() *nftables.Table {
	return &nftables.Table{Name: Table, Family: nftables.TableFamilyINet}
}

func keyType(name string) (nftables.SetDatatype, error) {
	switch name {
	case "ipv4_addr":
		return nftables.TypeIPAddr, nil
	case "ipv6_addr":
		return nftables.TypeIP6Addr, nil
	}
	return nftables.SetDatatype{}, fmt.Errorf("nft: unknown key type %q", name)
}

func buildSets(t *nftables.Table) []*nftables.Set {
	out := make([]*nftables.Set, 0, len(Sets))
	for _, s := range Sets {
		kt, err := keyType(s.KeyType)
		if err != nil {
			panic(err) // Sets is a compiled constant
		}
		out = append(out, &nftables.Set{
			Table:      t,
			Name:       s.Name,
			KeyType:    kt,
			HasTimeout: s.Timeout,
			Size:       uint32(s.Size),
		})
	}
	return out
}

func buildChain(t *nftables.Table) *nftables.Chain {
	if Pre.Type != "filter" || Pre.Hook != "prerouting" || Pre.Policy != "accept" {
		panic("nft: unsupported chain spec")
	}
	policy := nftables.ChainPolicyAccept
	prio := nftables.ChainPriority(Pre.Priority)
	return &nftables.Chain{
		Name:     Pre.Name,
		Table:    t,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: &prio,
		Policy:   &policy,
	}
}

// buildRules turns Pre.Rules into "<family> saddr @<set> drop" expressions.
// Any verdict other than drop is refused.
func buildRules(t *nftables.Table, c *nftables.Chain, sets []*nftables.Set) ([]*nftables.Rule, error) {
	byName := map[string]*nftables.Set{}
	for _, s := range sets {
		byName[s.Name] = s
	}
	var out []*nftables.Rule
	for _, r := range Pre.Rules {
		if r.Verdict != "drop" {
			return nil, fmt.Errorf("nft: verdict %q refused, drop only", r.Verdict)
		}
		set, ok := byName[r.Set]
		if !ok {
			return nil, fmt.Errorf("nft: unknown set %q", r.Set)
		}
		var proto byte
		var offset, length uint32
		switch r.Family {
		case "ip":
			proto, offset, length = unix.NFPROTO_IPV4, 12, 4
		case "ip6":
			proto, offset, length = unix.NFPROTO_IPV6, 8, 16
		default:
			return nil, fmt.Errorf("nft: unknown family %q", r.Family)
		}
		out = append(out, &nftables.Rule{
			Table: t,
			Chain: c,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
				&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
				&expr.Verdict{Kind: expr.VerdictDrop},
			},
		})
	}
	return out, nil
}

func tablePresent(c *nftables.Conn, name string) (*nftables.Table, error) {
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, err
	}
	for _, t := range tables {
		if t.Name == name && t.Family == nftables.TableFamilyINet {
			return t, nil
		}
	}
	return nil, nil
}

// complete reports whether the table holds exactly what Sets and Pre
// describe. Any lookup failure counts as incomplete.
func complete(c *nftables.Conn) bool {
	t := table()
	for _, spec := range Sets {
		s, err := c.GetSetByName(t, spec.Name)
		if err != nil || s.KeyType.Name != spec.KeyType || !s.HasTimeout || s.Interval || s.IsMap {
			return false
		}
	}
	ch, err := c.ListChain(t, Pre.Name)
	if err != nil || ch.Type != nftables.ChainTypeFilter || ch.Hooknum == nil || *ch.Hooknum != *nftables.ChainHookPrerouting ||
		ch.Priority == nil || int(*ch.Priority) != Pre.Priority || ch.Policy == nil || *ch.Policy != nftables.ChainPolicyAccept {
		return false
	}
	rules, err := c.GetRules(t, ch)
	if err != nil || len(rules) != len(Pre.Rules) {
		return false
	}
	for _, r := range rules {
		if len(r.Exprs) == 0 {
			return false
		}
		v, ok := r.Exprs[len(r.Exprs)-1].(*expr.Verdict)
		if !ok || v.Kind != expr.VerdictDrop {
			return false
		}
	}
	return true
}

// KernelExpiry is true: every element of block4/block6 carries its own
// kernel timeout (Ensure refuses a set without the timeout flag).
func (*Netlink) KernelExpiry() bool { return true }

// Ensure creates the table if absent, or replaces it in one batch when it
// is incomplete (someone flushed a chain or a set).
func (n *Netlink) Ensure() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, err := nftables.New()
	if err != nil {
		return err
	}
	present, err := tablePresent(c, Table)
	if err != nil {
		return err
	}
	if present != nil {
		if complete(c) {
			return nil
		}
		c.DelTable(table())
	}
	t := c.AddTable(table())
	sets := buildSets(t)
	for _, s := range sets {
		if err := c.AddSet(s, nil); err != nil {
			return err
		}
	}
	chain := c.AddChain(buildChain(t))
	rules, err := buildRules(t, chain, sets)
	if err != nil {
		return err
	}
	for _, r := range rules {
		c.AddRule(r)
	}
	return c.Flush()
}

// Exists reports whether the table is present and complete.
func (n *Netlink) Exists() (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, err := nftables.New()
	if err != nil {
		return false, err
	}
	present, err := tablePresent(c, Table)
	if err != nil || present == nil {
		return false, err
	}
	return complete(c), nil
}

func setFor(ip netip.Addr) (string, []byte, error) {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() {
		return "", nil, fmt.Errorf("nft: invalid address")
	}
	if ip.Is4() {
		b := ip.As4()
		return "block4", b[:], nil
	}
	b := ip.As16()
	return "block6", b[:], nil
}

// Block adds ip for ttl. Add, delete, add in one batch: the first add makes
// the delete valid when the element is absent, the second sets the new
// timeout when it was present.
func (n *Netlink) Block(ip netip.Addr, ttl time.Duration) error {
	if ttl < time.Second {
		return fmt.Errorf("nft: ttl too short")
	}
	name, key, err := setFor(ip)
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	c, err := nftables.New()
	if err != nil {
		return err
	}
	set, err := c.GetSetByName(table(), name)
	if err != nil {
		return err
	}
	el := []nftables.SetElement{{Key: key, Timeout: ttl}}
	if err := c.SetAddElements(set, el); err != nil {
		return err
	}
	if err := c.SetDeleteElements(set, []nftables.SetElement{{Key: key}}); err != nil {
		return err
	}
	if err := c.SetAddElements(set, el); err != nil {
		return err
	}
	return c.Flush()
}

// Unblock removes ip. An absent table or element is (false, nil).
func (n *Netlink) Unblock(ip netip.Addr) (bool, error) {
	name, key, err := setFor(ip)
	if err != nil {
		return false, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	c, err := nftables.New()
	if err != nil {
		return false, err
	}
	present, err := tablePresent(c, Table)
	if err != nil || present == nil {
		return false, err
	}
	set, err := c.GetSetByName(table(), name)
	if err != nil {
		return false, err
	}
	if err := c.SetDeleteElements(set, []nftables.SetElement{{Key: key}}); err != nil {
		return false, err
	}
	if err := c.Flush(); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Delete removes table inet callisto_sec and nothing else.
func (n *Netlink) Delete() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, err := nftables.New()
	if err != nil {
		return err
	}
	present, err := tablePresent(c, Table)
	if err != nil || present == nil {
		return err
	}
	c.DelTable(table())
	return c.Flush()
}

// Management reads mgmt4/mgmt6 of table inet callisto. Absent table →
// (nil, false, nil). A failure to list the tables is reported as a present
// table with an error, so that the denylist fails closed.
func (n *Netlink) Management() ([]netip.Prefix, bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, err := nftables.New()
	if err != nil {
		return nil, true, err
	}
	t, err := tablePresent(c, ManagementTable)
	if err != nil {
		return nil, true, err
	}
	if t == nil {
		return nil, false, nil
	}
	var out []netip.Prefix
	for _, name := range []string{"mgmt4", "mgmt6"} {
		s, err := c.GetSetByName(t, name)
		if err != nil {
			return nil, true, fmt.Errorf("nft: set %s: %w", name, err)
		}
		els, err := c.GetSetElements(s)
		if err != nil {
			return nil, true, fmt.Errorf("nft: elements of %s: %w", name, err)
		}
		decoded := make([]element, 0, len(els))
		for _, e := range els {
			addr, ok := netip.AddrFromSlice(e.Key)
			if !ok {
				return nil, true, fmt.Errorf("nft: set %s: bad key length %d", name, len(e.Key))
			}
			decoded = append(decoded, element{key: addr, end: e.IntervalEnd})
		}
		if s.Interval {
			out = append(out, intervalToPrefixes(decoded)...)
			continue
		}
		for _, e := range decoded {
			if !e.end {
				out = append(out, netip.PrefixFrom(e.key, e.key.BitLen()))
			}
		}
	}
	return out, true, nil
}
