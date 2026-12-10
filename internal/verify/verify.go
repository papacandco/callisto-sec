package verify

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// Refusal is why a command is refused; "" means accepted. It is reported to
// the server as the result output.
type Refusal string

// Refusals of Verify.
const (
	RefusedSignature  Refusal = "rejected:signature"
	RefusedUnknownKid Refusal = "rejected:unknown_kid"
	RefusedHost       Refusal = "rejected:host"
	RefusedExpired    Refusal = "rejected:expired"
	RefusedPayload    Refusal = "rejected:payload"
)

// ClockSkew is how far in the future issued_at may be.
const ClockSkew = 5 * time.Minute

// Verify accepts a command only when: its kid is compiled in, the payload
// parses strictly, the payload's kid is the kid it was delivered with, the
// Ed25519 signature verifies on SignContext + Canonical(payload), the host
// is this one, now is before expires_at, issued_at is at most ClockSkew
// ahead of now, and expires_at is at most CommandLifetime after issued_at.
func Verify(payload json.RawMessage, signature, kid string, hostID uuid.UUID, now time.Time) (Command, Refusal) {
	cmd, refusal := VerifySignatureOnly(payload, signature, kid, hostID)
	if refusal != "" {
		return Command{}, refusal
	}
	if !now.Before(cmd.ExpiresAt) || cmd.IssuedAt.After(now.Add(ClockSkew)) {
		return Command{}, RefusedExpired
	}
	return cmd, ""
}

// VerifySignatureOnly is Verify without the clock: it is used to rebuild the
// table from state.json, where the remaining time of a block is computed
// from the stored deadline.
func VerifySignatureOnly(payload json.RawMessage, signature, kid string, hostID uuid.UUID) (Command, Refusal) {
	pub, ok := PublicKeys[kid]
	if !ok {
		return Command{}, RefusedUnknownKid
	}
	cmd, err := ParsePayload(payload)
	if err != nil {
		return Command{}, RefusedPayload
	}
	if cmd.Kid != kid {
		return Command{}, RefusedSignature
	}
	if err := verifySignature(pub, cmd, signature); err != nil {
		if errors.Is(err, ErrBadPayload) {
			return Command{}, RefusedPayload
		}
		return Command{}, RefusedSignature
	}
	if cmd.HostID != hostID || hostID == uuid.Nil {
		return Command{}, RefusedHost
	}
	if cmd.ExpiresAt.Sub(cmd.IssuedAt) > CommandLifetime {
		return Command{}, RefusedPayload // already enforced by ParsePayload; kept explicit
	}
	return cmd, ""
}
