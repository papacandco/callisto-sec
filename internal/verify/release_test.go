//go:build !devkeys

package verify

import (
	"os"
	"testing"
)

// TestProductionKeysOnly runs in the release workflow
// (CALLISTO_SEC_RELEASE=1) before goreleaser: a release must carry at least
// one production key, and every key must pass productionKeyProblem (not the
// published test key, not a small-order point, 32 bytes).
func TestProductionKeysOnly(t *testing.T) {
	if os.Getenv("CALLISTO_SEC_RELEASE") != "1" {
		t.Skip("release check: set CALLISTO_SEC_RELEASE=1")
	}
	for _, p := range productionKeysProblems(PublicKeys) {
		t.Error(p)
	}
}

// TestProductionKeysAreSound runs in every build without -tags devkeys,
// release or not: no compiled key may be weak, even before the first one.
func TestProductionKeysAreSound(t *testing.T) {
	if len(PublicKeys) == 0 {
		return
	}
	for _, p := range productionKeysProblems(PublicKeys) {
		t.Error(p)
	}
}

// TestNoTestKeyWithoutTheTag: a build without -tags devkeys never knows the
// test kid.
func TestNoTestKeyWithoutTheTag(t *testing.T) {
	if _, ok := PublicKeys["csk-test-1"]; ok {
		t.Fatal("the test key is compiled without -tags devkeys")
	}
}
