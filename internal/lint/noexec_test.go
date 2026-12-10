package lint

import (
	"os"
	"path/filepath"
	"testing"
)

// TestNoProcessExecution walks every Go file of the module and fails on any
// way to start a process. The agent drives nftables over netlink; it never
// needs a shell or a child process, not even for diagnostics.
func TestNoProcessExecution(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (name == ".git" || name == "vendor" || name == "dist" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		files++
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		violations, err := Violations(path, src)
		if err != nil {
			return err
		}
		for _, v := range violations {
			t.Errorf("%s", v)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no Go file scanned: the module root was not found")
	}
}

// TestDetectorCatchesExec proves the detector is not vacuous.
func TestDetectorCatchesExec(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("testdata", "bad.go.txt"))
	if err != nil {
		t.Fatal(err)
	}
	violations, err := Violations("bad.go", src)
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 2 {
		t.Fatalf("want 2 violations, got %d: %v", len(violations), violations)
	}
}

func TestDetectorFollowsImportAliases(t *testing.T) {
	src := []byte(`package x

import (
	sc "syscall"
	run "os/exec"
)

func f() { _ = sc.ForkExec; _ = run.Command }
`)
	violations, err := Violations("alias.go", src)
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 2 {
		t.Fatalf("want 2 violations (aliased import, aliased selector), got %d: %v", len(violations), violations)
	}
}

func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", os.ErrNotExist
		}
		dir = parent
	}
}
