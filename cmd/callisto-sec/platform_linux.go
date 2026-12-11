//go:build linux

package main

import (
	"os"

	"github.com/papacandco/callisto-sec/internal/nft"
)

// firewallName names the agent's own rules in messages.
const firewallName = "table inet " + nft.Table

// platformExitRevoked matches RestartPreventExitStatus=78 of the unit.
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

func platformFirewall() (nft.Firewall, error) {
	fw, err := nft.New()
	if err != nil {
		return nil, err
	}
	return fw, nil
}

// platformLookupIDs: the agent runs as the system user callisto-sec.
func platformLookupIDs(name string) (int, int, error) { return lookupServiceIDs(name) }
