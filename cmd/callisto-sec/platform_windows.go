//go:build windows

package main

import (
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/papacandco/callisto-sec/internal/nft"
	"github.com/papacandco/callisto-sec/internal/wfp"
)

// firewallName names the agent's own rules in messages.
const firewallName = "WFP sublayer " + wfp.Name

// platformExitRevoked: serviceHandler reports it as a clean stop, so the
// recovery actions do not restart the service.
const platformExitRevoked = 78

func platformPaths() paths {
	base := filepath.Join(programData(), "Callisto", "callisto-sec")
	return paths{
		Config:     filepath.Join(base, "config.toml"),
		Disabled:   filepath.Join(base, "disabled"),
		Credential: filepath.Join(base, "credential"),
		State:      filepath.Join(base, "state.json"),
	}
}

// programData is the known folder, not %ProgramData% from the environment.
func programData() string {
	if dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil && filepath.IsAbs(dir) {
		return dir
	}
	return `C:\ProgramData`
}

// platformGeteuid is 0 for an elevated administrator or LocalSystem, the
// Windows meaning of "run as root".
func platformGeteuid() int {
	if windows.GetCurrentProcessToken().IsElevated() {
		return 0
	}
	return 1
}

func platformFirewall() (nft.Firewall, error) {
	fw, err := wfp.New()
	if err != nil {
		return nil, err
	}
	return fw, nil
}

// platformLookupIDs: the service runs as LocalSystem; files are protected
// by the directory's DACL (ownDir), not by a uid. -1 keeps the owner.
func platformLookupIDs(string) (int, int, error) { return -1, -1, nil }
