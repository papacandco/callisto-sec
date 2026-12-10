//go:build !devkeys

package verify

import "crypto/ed25519"

// PublicKeys are the production command-signing keys, by kid
// (csk-YYYY-MM): the current one and, during a rotation, the next one.
// Nothing the server sends can replace them.
//
// Intentionally empty until the first release: the owner generates the
// production key pair in callisto-logs (`go run ./tools/genseckey -kid
// csk-YYYY-MM`), keeps the seed in the callisto-sec-signing Secret, and adds
// the public key here through a reviewed pull request. The release workflow
// refuses to publish while this table is empty (TestProductionKeysOnly).
// With no key, every command is refused as rejected:unknown_kid.
var PublicKeys = map[string]ed25519.PublicKey{}
