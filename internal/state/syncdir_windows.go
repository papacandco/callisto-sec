//go:build windows

package state

// syncDir is a no-op on Windows: NTFS journals the rename (MoveFileEx), and
// FlushFileBuffers refuses a directory opened for reading, which would make
// every save fail.
func syncDir(string) error { return nil }
