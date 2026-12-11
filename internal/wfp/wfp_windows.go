//go:build windows

package wfp

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"github.com/tailscale/wf"

	"github.com/papacandco/callisto-sec/internal/nft"
)

// FWP_E_* results (fwpmu.h), returned by WFP as HRESULTs.
const (
	errFilterNotFound   = syscall.Errno(0x80320003)
	errProviderNotFound = syscall.Errno(0x80320005)
	errSublayerNotFound = syscall.Errno(0x80320007)
	errAlreadyExists    = syscall.Errno(0x80320009)
)

var (
	providerID = wf.ProviderID(ProviderID)
	sublayerID = wf.SublayerID(SublayerID)
)

// WFP is the agent's Windows Filtering Platform backend. Every call opens
// a short non-dynamic session (administrators and LocalSystem only).
type WFP struct{}

var _ nft.Firewall = (*WFP)(nil)

// New checks that a WFP session can be opened.
func New() (*WFP, error) {
	s, err := open()
	if err != nil {
		return nil, err
	}
	_ = s.Close()
	return &WFP{}, nil
}

func open() (*wf.Session, error) {
	s, err := wf.New(&wf.Options{
		Name:        Name,
		Description: "Callisto remote IP blocking agent",
		Dynamic:     false, // objects outlive the session, not a reboot
	})
	if err != nil {
		return nil, fmt.Errorf("wfp session: %w", err)
	}
	return s, nil
}

func with(fn func(*wf.Session) error) error {
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	return fn(s)
}

// KernelExpiry is false: a WFP filter has no timeout.
func (*WFP) KernelExpiry() bool { return false }

// Ensure creates the provider and the sublayer if either is missing.
func (*WFP) Ensure() error {
	return with(func(s *wf.Session) error {
		hasProvider, hasSublayer, err := present(s)
		if err != nil {
			return err
		}
		if !hasProvider {
			err := s.AddProvider(&wf.Provider{ID: providerID, Name: Name, Description: "Callisto remote IP blocking agent"})
			if err != nil && !errors.Is(err, errAlreadyExists) {
				return fmt.Errorf("wfp add provider: %w", err)
			}
		}
		if !hasSublayer {
			err := s.AddSublayer(&wf.Sublayer{ID: sublayerID, Name: Name, Description: "Signed IP blocks", Provider: providerID, Weight: SublayerWeight})
			if err != nil && !errors.Is(err, errAlreadyExists) {
				return fmt.Errorf("wfp add sublayer: %w", err)
			}
		}
		return nil
	})
}

func present(s *wf.Session) (provider, sublayer bool, err error) {
	providers, err := s.Providers()
	if err != nil {
		return false, false, fmt.Errorf("wfp list providers: %w", err)
	}
	for _, p := range providers {
		if p.ID == providerID {
			provider = true
		}
	}
	sublayers, err := s.Sublayers(providerID)
	if err != nil {
		return false, false, fmt.Errorf("wfp list sublayers: %w", err)
	}
	for _, sl := range sublayers {
		if sl.ID == sublayerID {
			sublayer = true
		}
	}
	return provider, sublayer, nil
}

// Exists reports whether the provider and the sublayer are both present.
func (*WFP) Exists() (bool, error) {
	var ok bool
	err := with(func(s *wf.Session) error {
		p, sl, err := present(s)
		ok = p && sl
		return err
	})
	return ok, err
}

// Block adds the block filter of ip; already present is fine. ttl is kept
// by the agent, not by WFP.
func (*WFP) Block(ip netip.Addr, _ time.Duration) error {
	if !ip.IsValid() {
		return errors.New("wfp block: invalid address")
	}
	ip = canonical(ip)
	layer := wf.LayerInboundIPPacketV4
	if ip.Is6() {
		layer = wf.LayerInboundIPPacketV6
	}
	return with(func(s *wf.Session) error {
		err := s.AddRule(&wf.Rule{
			ID:          wf.RuleID(RuleID(ip)),
			Name:        Name + " block " + ip.String(),
			Description: "Signed by Callisto; removed by the agent at the end of the order",
			Layer:       layer,
			Sublayer:    sublayerID,
			Weight:      RuleWeight,
			Conditions:  []*wf.Match{{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: ip}},
			Action:      wf.ActionBlock,
			Provider:    providerID,
		})
		if err != nil && !errors.Is(err, errAlreadyExists) {
			return fmt.Errorf("wfp add filter: %w", err)
		}
		return nil
	})
}

// Unblock deletes the block filter of ip; absent → (false, nil).
func (*WFP) Unblock(ip netip.Addr) (bool, error) {
	if !ip.IsValid() {
		return false, errors.New("wfp unblock: invalid address")
	}
	removed := false
	err := with(func(s *wf.Session) error {
		switch err := s.DeleteRule(wf.RuleID(RuleID(ip))); {
		case err == nil:
			removed = true
		case errors.Is(err, errFilterNotFound):
		default:
			return fmt.Errorf("wfp delete filter: %w", err)
		}
		return nil
	})
	return removed, err
}

// Delete removes every filter of the agent's sublayer, the sublayer and the
// provider, and nothing else. Absent → nil.
func (*WFP) Delete() error {
	return with(func(s *wf.Session) error {
		rules, err := s.Rules()
		if err != nil {
			return fmt.Errorf("wfp list filters: %w", err)
		}
		for _, r := range rules {
			if r.Sublayer != sublayerID {
				continue
			}
			if err := s.DeleteRule(r.ID); err != nil && !errors.Is(err, errFilterNotFound) {
				return fmt.Errorf("wfp delete filter: %w", err)
			}
		}
		if err := s.DeleteSublayer(sublayerID); err != nil && !errors.Is(err, errSublayerNotFound) {
			return fmt.Errorf("wfp delete sublayer: %w", err)
		}
		if err := s.DeleteProvider(providerID); err != nil && !errors.Is(err, errProviderNotFound) {
			return fmt.Errorf("wfp delete provider: %w", err)
		}
		return nil
	})
}

// Management: Windows has no Callisto firewall table to read.
func (*WFP) Management() ([]netip.Prefix, bool, error) { return nil, false, nil }
