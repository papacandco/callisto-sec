//go:build darwin

package main

import (
	"os"

	"github.com/papacandco/callisto-sec/internal/nft"
	"github.com/papacandco/callisto-sec/internal/pf"
)

// firewallName names the agent's own rules in messages.
const firewallName = "pf anchor " + pf.Anchor

// platformExitRevoked is 0: the LaunchDaemon's KeepAlive restarts any
// non-zero exit.
const platformExitRevoked = 0

func platformPaths() paths {
	return paths{
		Config:     "/etc/callisto-sec/config.toml",
		Disabled:   "/etc/callisto-sec/disabled",
		Credential: "/var/db/callisto-sec/credential",
		State:      "/var/db/callisto-sec/state.json",
	}
}

func platformGeteuid() int { return os.Geteuid() }

func platformFirewall() (nft.Firewall, error) {
	fw, err := pf.New()
	if err != nil {
		return nil, err
	}
	return fw, nil
}

// platformLookupIDs: /dev/pf is root only, so the LaunchDaemon runs as root
// and the credential and state stay root's.
func platformLookupIDs(string) (int, int, error) { return 0, 0, nil }
