//go:build unix

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ownDir creates dir (0700) if needed and gives it to uid:gid without ever
// following a link: it is opened with O_NOFOLLOW|O_DIRECTORY, checked to be
// owned by root or by uid already, then changed through the descriptor
// (fchown, fchmod). A symlink, a non-directory or a directory of any other
// owner is refused.
func ownDir(dir string, uid, gid int) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s is not a plain directory: %w", dir, err)
	}
	f := os.NewFile(uintptr(fd), dir)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return fmt.Errorf("%s is not a plain directory", dir)
	}
	if owner := int(st.Uid); owner != 0 && owner != uid {
		return fmt.Errorf("%s belongs to uid %d, neither root nor %s", dir, owner, ServiceUser)
	}
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	return f.Chmod(0o700)
}
