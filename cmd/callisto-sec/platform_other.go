//go:build unix && !linux && !darwin

package main

import (
	"os"

	"github.com/papacandco/callisto-sec/internal/nft"
)

// The BSDs are out of scope: the binary builds, the firewall refuses.
const firewallName = "unsupported firewall"

const platformExitRevoked = 78

func platformPaths() paths {
	return paths{
		Config:     "/etc/callisto-sec/config.toml",
		Disabled:   "/etc/callisto-sec/disabled",
		Credential: "/var/lib/callisto-sec/credential",
		State:      "/var/lib/callisto-sec/state.json",
	}
}

func platformGeteuid() int { return os.Geteuid() }

func platformFirewall() (nft.Firewall, error) { return nil, nft.ErrUnsupported }

func platformLookupIDs(name string) (int, int, error) { return lookupServiceIDs(name) }
