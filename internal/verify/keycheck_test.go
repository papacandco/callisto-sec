package verify

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"testing"
)

var productionKid = regexp.MustCompile(`^csk-[0-9]{4}-[0-9]{2}$`)

// productionKeysProblems lists why a key table must not ship in a release.
func productionKeysProblems(keys map[string]ed25519.PublicKey) []string {
	if len(keys) == 0 {
		return []string{"no production public key compiled in (internal/verify/keys_prod.go)"}
	}
	var out []string
	for kid, key := range keys {
		if !productionKid.MatchString(kid) {
			out = append(out, fmt.Sprintf("kid %q is not a production kid", kid))
		}
		if problem := productionKeyProblem(key); problem != "" {
			out = append(out, fmt.Sprintf("kid %q: refused as a production key: %s", kid, problem))
		}
	}
	sort.Strings(out)
	return out
}

// testPublicKey is the public half of the published test seed 0x00..0x1f
// (kid csk-test-1): anyone can sign with it, so it must never be a
// production key, whatever kid it is filed under.
func testPublicKey() ed25519.PublicKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

// productionKeyProblem says why key must not be a production key, or "".
// Go's ed25519.Verify accepts a small-order public key, and signatures that
// verify for any message can be made for such a key.
func productionKeyProblem(key ed25519.PublicKey) string {
	if len(key) != ed25519.PublicKeySize {
		return "not 32 bytes"
	}
	if key.Equal(testPublicKey()) {
		return "the published test key"
	}
	x, y, ok := decodePoint(key)
	if !ok {
		return "not a point of the curve"
	}
	if isSmallOrder(x, y) {
		return "small-order point"
	}
	return ""
}

// Edwards25519 over GF(p), p = 2^255 - 19, -x^2 + y^2 = 1 + d x^2 y^2.
var (
	fieldP  = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	curveD  = mod(new(big.Int).Mul(big.NewInt(-121665), inv(big.NewInt(121666))))
	sqrtM1  = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(fieldP, big.NewInt(1)), 2), fieldP)
	bigOne  = big.NewInt(1)
	bigZero = big.NewInt(0)
)

func mod(a *big.Int) *big.Int { return new(big.Int).Mod(a, fieldP) }
func inv(a *big.Int) *big.Int { return new(big.Int).ModInverse(mod(a), fieldP) }

// decodePoint follows the decoding Go's ed25519 uses, which accepts
// non-canonical encodings (y >= p, and x = 0 with the sign bit set).
func decodePoint(enc []byte) (x, y *big.Int, ok bool) {
	le := make([]byte, 32)
	copy(le, enc)
	sign := le[31] >> 7
	le[31] &= 0x7f
	be := make([]byte, 32)
	for i := range le {
		be[31-i] = le[i]
	}
	y = mod(new(big.Int).SetBytes(be))
	y2 := mod(new(big.Int).Mul(y, y))
	u := mod(new(big.Int).Sub(y2, bigOne))
	v := mod(new(big.Int).Add(new(big.Int).Mul(curveD, y2), bigOne))
	x2 := mod(new(big.Int).Mul(u, inv(v)))
	// p = 5 mod 8: candidate root x2^((p+3)/8), times sqrt(-1) if needed.
	x = new(big.Int).Exp(x2, new(big.Int).Rsh(new(big.Int).Add(fieldP, big.NewInt(3)), 3), fieldP)
	if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		x = mod(new(big.Int).Mul(x, sqrtM1))
		if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
			return nil, nil, false
		}
	}
	if x.Bit(0) != uint(sign) {
		x = mod(new(big.Int).Neg(x))
	}
	return x, y, true
}

func addPoints(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	t := mod(new(big.Int).Mul(curveD, new(big.Int).Mul(new(big.Int).Mul(x1, x2), new(big.Int).Mul(y1, y2))))
	x3 := mod(new(big.Int).Mul(new(big.Int).Add(new(big.Int).Mul(x1, y2), new(big.Int).Mul(y1, x2)), inv(new(big.Int).Add(bigOne, t))))
	y3 := mod(new(big.Int).Mul(new(big.Int).Add(new(big.Int).Mul(y1, y2), new(big.Int).Mul(x1, x2)), inv(new(big.Int).Sub(bigOne, t))))
	return x3, y3
}

// isSmallOrder: the curve's torsion has order 8, so P is of small order
// exactly when [8]P is the identity (0, 1).
func isSmallOrder(x, y *big.Int) bool {
	for i := 0; i < 3; i++ {
		x, y = addPoints(x, y, x, y)
	}
	return x.Cmp(bigZero) == 0 && y.Cmp(bigOne) == 0
}

// TestTheTestKeyUnderAProductionKidIsRefused: the scenario of the review,
// a staging public key copied into keys_prod.go under a production kid.
func TestTheTestKeyUnderAProductionKidIsRefused(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0xa0 + i)
	}
	good := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if p := productionKeysProblems(map[string]ed25519.PublicKey{"csk-2026-12": good}); len(p) != 0 {
		t.Fatalf("a sound table refused: %v", p)
	}
	for name, keys := range map[string]map[string]ed25519.PublicKey{
		"test key":      {"csk-2026-12": testPublicKey()},
		"test key, too": {"csk-2026-12": good, "csk-2027-01": testPublicKey()},
		"small order":   {"csk-2026-12": make(ed25519.PublicKey, 32)},
		"short key":     {"csk-2026-12": good[:16]},
		"empty table":   {},
		"test kid":      {"csk-test-1": good},
	} {
		if p := productionKeysProblems(keys); len(p) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func mustHex(t *testing.T, s string) ed25519.PublicKey {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestProductionKeyProblemCases(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0xa0 + i)
	}
	good := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if p := productionKeyProblem(good); p != "" {
		t.Fatalf("a regular key refused: %s", p)
	}
	withSign := func(k ed25519.PublicKey) ed25519.PublicKey {
		c := append(ed25519.PublicKey(nil), k...)
		c[31] |= 0x80
		return c
	}
	identity := mustHex(t, "0100000000000000000000000000000000000000000000000000000000000000")
	cases := map[string]struct {
		key  ed25519.PublicKey
		want string
	}{
		"published test key":        {testPublicKey(), "the published test key"},
		"test key from the vector":  {mustHex(t, "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"), "the published test key"},
		"31 bytes":                  {good[:31], "not 32 bytes"},
		"33 bytes":                  {append(append(ed25519.PublicKey(nil), good...), 0), "not 32 bytes"},
		"empty":                     {nil, "not 32 bytes"},
		"identity (order 1)":        {identity, "small-order point"},
		"identity, sign bit set":    {withSign(identity), "small-order point"},
		"all zero (order 4)":        {make(ed25519.PublicKey, 32), "small-order point"},
		"y = -1 (order 2)":          {mustHex(t, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), "small-order point"},
		"y = p (non-canonical 0)":   {mustHex(t, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), "small-order point"},
		"y = p+1 (non-canonical 1)": {mustHex(t, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), "small-order point"},
		"order 8, first":            {mustHex(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "small-order point"},
		"order 8, second":           {mustHex(t, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "small-order point"},
		"order 8, negated":          {withSign(mustHex(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")), "small-order point"},
		"not on the curve":          {mustHex(t, "0200000000000000000000000000000000000000000000000000000000000000"), "not a point of the curve"},
	}
	for name, c := range cases {
		if got := productionKeyProblem(c.key); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}
