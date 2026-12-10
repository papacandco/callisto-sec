//go:build !devkeys

package verify

import (
	"crypto/ed25519"
	"os"
	"regexp"
	"testing"
)

var productionKid = regexp.MustCompile(`^csk-[0-9]{4}-[0-9]{2}$`)

// TestProductionKeysOnly runs in the release workflow
// (CALLISTO_SEC_RELEASE=1) before goreleaser: a release must carry at least
// one production key and nothing else.
func TestProductionKeysOnly(t *testing.T) {
	if os.Getenv("CALLISTO_SEC_RELEASE") != "1" {
		t.Skip("release check: set CALLISTO_SEC_RELEASE=1")
	}
	if len(PublicKeys) < 1 {
		t.Fatal("no production public key compiled in (internal/verify/keys_prod.go)")
	}
	for kid, key := range PublicKeys {
		if !productionKid.MatchString(kid) {
			t.Errorf("kid %q is not a production kid", kid)
		}
		if len(key) != ed25519.PublicKeySize {
			t.Errorf("kid %q: key of %d bytes", kid, len(key))
		}
	}
}

// TestNoTestKeyWithoutTheTag: a build without -tags devkeys never knows the
// test kid.
func TestNoTestKeyWithoutTheTag(t *testing.T) {
	if _, ok := PublicKeys["csk-test-1"]; ok {
		t.Fatal("the test key is compiled without -tags devkeys")
	}
}
