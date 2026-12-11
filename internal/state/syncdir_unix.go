//go:build unix

package state

import "os"

// syncDir makes the rename of the state file durable: fsync of the
// directory that holds it.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
