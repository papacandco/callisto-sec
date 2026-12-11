// Package wfp drives the agent's Windows Filtering Platform objects: one
// provider, one sublayer, and one block filter per address at the
// INBOUND_IPPACKET_V4/V6 layers. It never touches a filter, sublayer or
// provider of anybody else: every object it deletes carries its sublayer.
//
// Objects are not persistent: they survive the agent process (status,
// disable and uninstall run in other processes) but not a reboot or a
// restart of the Base Filtering Engine, after which the agent re-applies its
// signed blocks. WFP has no per-filter timeout, so the agent expires its
// blocks itself (KernelExpiry is false).
//
// This file is portable so the identifiers are tested on every platform;
// the WFP calls live in wfp_windows.go.
package wfp

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
)

// GUID mirrors windows.GUID.
type GUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// Fixed identifiers of the agent's provider and sublayer. Never change them:
// an upgraded agent must find and delete the objects of the previous one.
var (
	ProviderID = GUID{0x6b1f1c9e, 0x4d2a, 0x4c8f, [8]byte{0x9a, 0x3e, 0x51, 0x7c, 0x0d, 0x22, 0x8b, 0x41}}
	SublayerID = GUID{0x2f8e7a13, 0x9c4b, 0x4e61, [8]byte{0xb7, 0x05, 0x3a, 0x9d, 0x6e, 0x14, 0xc2, 0x58}}
)

// Name is shown in Windows administrative tools (netsh wfp show filters).
const Name = "callisto-sec"

// SublayerWeight places the sublayer high; a block in any sublayer wins
// over a soft permit in another one whatever the order.
const SublayerWeight = 0xF000

// RuleWeight is the weight of each block filter inside the sublayer.
const RuleWeight = 1000

// RuleID is the identifier of the block filter of ip: derived from the
// address so Unblock can delete it without a lookup, and identical across
// restarts so a second Block of the same address is a no-op.
func RuleID(ip netip.Addr) GUID {
	sum := sha256.Sum256([]byte("callisto-sec/" + canonical(ip).String()))
	g := GUID{
		Data1: binary.BigEndian.Uint32(sum[0:4]),
		Data2: binary.BigEndian.Uint16(sum[4:6]),
		Data3: binary.BigEndian.Uint16(sum[6:8])&0x0fff | 0x5000, // version 5 style
	}
	copy(g.Data4[:], sum[8:16])
	g.Data4[0] = g.Data4[0]&0x3f | 0x80 // RFC 4122 variant
	return g
}

// canonical drops the zone and unmaps IPv4-mapped IPv6 addresses.
func canonical(ip netip.Addr) netip.Addr { return ip.Unmap().WithZone("") }
