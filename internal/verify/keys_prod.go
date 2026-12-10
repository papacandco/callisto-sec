//go:build !devkeys

package verify

import (
	"crypto/ed25519"
	"encoding/base64"
)

// PublicKeys are the production command-signing keys, by kid
// (csk-YYYY-MM): the current one and, during a rotation, the next one.
// Nothing the server sends can replace them.
//
// The owner generates each key pair in callisto-logs (`go run
// ./tools/genseckey -kid csk-YYYY-MM`), keeps the seed in the
// callisto-sec-signing Secret (SEC_SIGNING_KID = the kid below), and adds the
// public key here through a reviewed pull request. A kid not listed here is
// refused as rejected:unknown_kid.
var PublicKeys = map[string]ed25519.PublicKey{
	"csk-2026-12": mustKey("aPUhk4nyw5NrmMupAd53LEiCe0HnySDmGoSHHmDLTQE="),
}

func mustKey(b64 string) ed25519.PublicKey {
	k, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(k) != ed25519.PublicKeySize {
		panic("verify: bad compiled public key")
	}
	return ed25519.PublicKey(k)
}
