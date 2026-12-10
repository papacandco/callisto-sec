//go:build devkeys

package verify

import (
	"crypto/ed25519"
	"encoding/base64"
)

// PublicKeys, with -tags devkeys, holds only the public test key: kid
// csk-test-1, derived from the published seed bytes 0x00..0x1f (seed_hex in
// testdata/sign-vectors.json). It signs nothing real; a staging signer uses
// it. Released binaries are never built with this tag.
var PublicKeys = map[string]ed25519.PublicKey{
	"csk-test-1": mustKey("A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="),
}

func mustKey(b64 string) ed25519.PublicKey {
	k, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(k) != ed25519.PublicKeySize {
		panic("verify: bad compiled public key")
	}
	return ed25519.PublicKey(k)
}
