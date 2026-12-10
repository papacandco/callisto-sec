//go:build devkeys

package verify

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestDevKeyIsTheVectorKey(t *testing.T) {
	v := loadVectors(t)
	seed, err := hex.DecodeString(v.SeedHex)
	if err != nil {
		t.Fatal(err)
	}
	want := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if base64.StdEncoding.EncodeToString(want) != v.PublicKeyB64 {
		t.Fatal("vector public key does not match the seed")
	}
	if len(PublicKeys) != 1 || !PublicKeys[v.Kid].Equal(want) {
		t.Fatalf("devkeys must compile exactly the test key %s", v.Kid)
	}
}

func vectorNow(t *testing.T, payload json.RawMessage) (Command, time.Time) {
	t.Helper()
	cmd, err := ParsePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	return cmd, cmd.IssuedAt.Add(time.Minute)
}

func TestSignVectorsVerify(t *testing.T) {
	v := loadVectors(t)
	for _, vec := range v.Vectors {
		cmd, now := vectorNow(t, vec.Command)
		got, refusal := Verify(vec.Command, vec.Signature, v.Kid, cmd.HostID, now)
		if refusal != "" {
			t.Fatalf("%s: refused %q", vec.Name, refusal)
		}
		if got != cmd {
			t.Fatalf("%s: got %+v", vec.Name, got)
		}
		if _, refusal := VerifySignatureOnly(vec.Command, vec.Signature, v.Kid, cmd.HostID); refusal != "" {
			t.Fatalf("%s: signature-only refused %q", vec.Name, refusal)
		}
	}
}

func TestVerifyRefusesTampering(t *testing.T) {
	v := loadVectors(t)
	vec := v.Vectors[0]
	cmd, now := vectorNow(t, vec.Command)
	tampered := map[string][2]string{
		"ip":      {`"203.0.113.7"`, `"203.0.113.8"`},
		"ttl_s":   {`"ttl_s":86400`, `"ttl_s":86401`},
		"host_id": {`"33333333-3333-4333-8333-333333333333"`, `"33333333-3333-4333-8333-333333333334"`},
		"org":     {`"22222222-2222-4222-8222-222222222222"`, `"22222222-2222-4222-8222-222222222223"`},
		"action":  {`"block_ip"`, `"unblock_ip"`},
	}
	for name, r := range tampered {
		payload := strings.Replace(vec.Canonical, r[0], r[1], 1)
		if name == "action" {
			payload = strings.Replace(payload, `"ttl_s":86400`, `"ttl_s":0`, 1)
		}
		if payload == vec.Canonical {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, refusal := Verify(json.RawMessage(payload), vec.Signature, v.Kid, cmd.HostID, now); refusal != RefusedSignature {
			t.Errorf("%s: got %q, want %q", name, refusal, RefusedSignature)
		}
	}
	other := v.Vectors[1].Signature
	if _, refusal := Verify(vec.Command, other, v.Kid, cmd.HostID, now); refusal != RefusedSignature {
		t.Errorf("signature of another command: got %q", refusal)
	}
	for _, sig := range []string{"", "not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, refusal := Verify(vec.Command, sig, v.Kid, cmd.HostID, now); refusal != RefusedSignature {
			t.Errorf("signature %q: got %q", sig, refusal)
		}
	}
}

func TestVerifyOtherHost(t *testing.T) {
	v := loadVectors(t)
	vec := v.Vectors[0]
	_, now := vectorNow(t, vec.Command)
	other := uuid.MustParse("99999999-9999-4999-8999-999999999999")
	if _, refusal := Verify(vec.Command, vec.Signature, v.Kid, other, now); refusal != RefusedHost {
		t.Fatalf("got %q, want %q", refusal, RefusedHost)
	}
	if _, refusal := VerifySignatureOnly(vec.Command, vec.Signature, v.Kid, other); refusal != RefusedHost {
		t.Fatalf("signature-only: got %q, want %q", refusal, RefusedHost)
	}
}

func TestVerifyClockBounds(t *testing.T) {
	v := loadVectors(t)
	vec := v.Vectors[0]
	cmd, _ := vectorNow(t, vec.Command)
	cases := map[string]time.Time{
		"at expires_at":      cmd.ExpiresAt,
		"after expires_at":   cmd.ExpiresAt.Add(time.Hour),
		"issued 6 min ahead": cmd.IssuedAt.Add(-6 * time.Minute),
		"issued 5m1s ahead":  cmd.IssuedAt.Add(-5*time.Minute - time.Second),
	}
	for name, now := range cases {
		if _, refusal := Verify(vec.Command, vec.Signature, v.Kid, cmd.HostID, now); refusal != RefusedExpired {
			t.Errorf("%s: got %q, want %q", name, refusal, RefusedExpired)
		}
	}
	for name, now := range map[string]time.Time{
		"issued 5 min ahead": cmd.IssuedAt.Add(-5 * time.Minute),
		"one second left":    cmd.ExpiresAt.Add(-time.Second),
	} {
		if _, refusal := Verify(vec.Command, vec.Signature, v.Kid, cmd.HostID, now); refusal != "" {
			t.Errorf("%s: refused %q", name, refusal)
		}
	}
	// The signature-only check, used to rebuild from state.json, ignores the clock.
	if _, refusal := VerifySignatureOnly(vec.Command, vec.Signature, v.Kid, cmd.HostID); refusal != "" {
		t.Errorf("signature-only: %q", refusal)
	}
}

func TestVerifyUnknownKid(t *testing.T) {
	v := loadVectors(t)
	vec := v.Vectors[0]
	cmd, now := vectorNow(t, vec.Command)
	if _, refusal := Verify(vec.Command, vec.Signature, "csk-2099-01", cmd.HostID, now); refusal != RefusedUnknownKid {
		t.Fatalf("got %q, want %q", refusal, RefusedUnknownKid)
	}
}

func TestVerifyKidMustMatchThePayload(t *testing.T) {
	v := loadVectors(t)
	vec := v.Vectors[0]
	cmd, now := vectorNow(t, vec.Command)
	saved := PublicKeys
	t.Cleanup(func() { PublicKeys = saved })
	PublicKeys = map[string]ed25519.PublicKey{"csk-test-1": saved["csk-test-1"], "csk-test-2": saved["csk-test-1"]}
	if _, refusal := Verify(vec.Command, vec.Signature, "csk-test-2", cmd.HostID, now); refusal != RefusedSignature {
		t.Fatalf("got %q, want %q", refusal, RefusedSignature)
	}
}

func TestVerifyReorderedJSONB(t *testing.T) {
	v := loadVectors(t)
	vec := v.Vectors[0]
	cmd, now := vectorNow(t, vec.Command)
	// The key order and spacing Postgres gives back from a JSONB column.
	jsonb := `{"v": 1, "ip": "203.0.113.7", "kid": "csk-test-1", "ttl_s": 86400, "action": "block_ip", "host_id": "33333333-3333-4333-8333-333333333333", "purpose": "command", "issued_at": "2026-12-10T12:00:00Z", "command_id": "11111111-1111-4111-8111-111111111111", "expires_at": "2026-12-10T12:10:00Z", "organization_id": "22222222-2222-4222-8222-222222222222"}`
	if _, refusal := Verify(json.RawMessage(jsonb), vec.Signature, v.Kid, cmd.HostID, now); refusal != "" {
		t.Fatalf("refused %q", refusal)
	}
}

func TestVerifyBadPayload(t *testing.T) {
	v := loadVectors(t)
	vec := v.Vectors[0]
	cmd, now := vectorNow(t, vec.Command)
	if _, refusal := Verify(json.RawMessage(`{"v":1}`), vec.Signature, v.Kid, cmd.HostID, now); refusal != RefusedPayload {
		t.Fatalf("got %q, want %q", refusal, RefusedPayload)
	}
}
