//go:build !linux

package nft

import (
	"net/netip"
	"time"
)

// Netlink is unavailable outside Linux; it exists so the module builds on
// developer machines. Every method returns ErrUnsupported.
type Netlink struct{}

var _ Firewall = (*Netlink)(nil)

// New returns ErrUnsupported outside Linux.
func New() (*Netlink, error) { return nil, ErrUnsupported }

func (*Netlink) KernelExpiry() bool                    { return true }
func (*Netlink) Ensure() error                         { return ErrUnsupported }
func (*Netlink) Exists() (bool, error)                 { return false, ErrUnsupported }
func (*Netlink) Block(netip.Addr, time.Duration) error { return ErrUnsupported }
func (*Netlink) Unblock(netip.Addr) (bool, error)      { return false, ErrUnsupported }
func (*Netlink) Delete() error                         { return ErrUnsupported }
func (*Netlink) Management() ([]netip.Prefix, bool, error) {
	return nil, true, ErrUnsupported
}
