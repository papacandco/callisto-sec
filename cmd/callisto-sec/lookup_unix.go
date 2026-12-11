//go:build unix && !darwin

package main

import (
	"os/user"
	"strconv"
)

// lookupServiceIDs returns the uid and gid of the system user name (the
// macOS LaunchDaemon runs as root and needs none).
func lookupServiceIDs(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}
