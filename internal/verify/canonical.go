// Package verify checks the signed commands of Callisto: the canonical
// format, the Ed25519 signature against the public keys compiled into the
// binary, the host, the clock and the bounds.
//
// canonical.go is a copy of callisto-logs internal/sec/canonical.go, to be
// changed together: same format, same API, without Sign (the agent never
// signs). The shared vectors are testdata/sign-vectors.json, copied byte for
// byte from callisto-logs internal/sec/testdata/ and never regenerated here.
package verify

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// SignContext is prefixed to the canonical bytes before signing: a
// signature made for another purpose with the same key can never pass for
// a command.
const SignContext = "callisto-sec/v1\n"

// Command values.
const (
	PayloadVersion = 1
	PurposeCommand = "command"
	ActionBlock    = "block_ip"
	ActionUnblock  = "unblock_ip"
)

// Bounds of a command, shared with the agent and with the
// chk_security_commands_ttl constraint.
const (
	MinTTLSeconds = 60
	MaxTTLSeconds = 2592000 // 30 days
	// CommandLifetime is the longest expires_at - issued_at.
	CommandLifetime = 10 * time.Minute
)

// timeLayout is RFC 3339 in UTC to the second, nothing else.
const timeLayout = "2006-01-02T15:04:05Z"

var kidPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

var (
	// ErrBadPayload: a field outside its allowed shape or bounds.
	ErrBadPayload = errors.New("sec: bad command payload")
	// ErrBadSignature: the signature does not verify for this command.
	ErrBadSignature = errors.New("sec: bad command signature")
)

// Command is one signed instruction: block or unblock one address on one
// host. Nothing else can be expressed.
type Command struct {
	V              int
	Kid            string
	Purpose        string
	CommandID      uuid.UUID
	OrganizationID uuid.UUID
	HostID         uuid.UUID
	Action         string // ActionBlock | ActionUnblock
	IP             netip.Addr
	TTLSeconds     int       // MinTTLSeconds..MaxTTLSeconds for a block, 0 for an unblock
	IssuedAt       time.Time // UTC, to the second
	ExpiresAt      time.Time // UTC, to the second, at most IssuedAt + CommandLifetime
}

func bad(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrBadPayload}, args...)...)
}

// validate checks every field against the one shape the agent accepts.
func validate(c Command) error {
	switch {
	case c.V != PayloadVersion:
		return bad("v must be %d", PayloadVersion)
	case !kidPattern.MatchString(c.Kid):
		return bad("kid must match %s", kidPattern)
	case c.Purpose != PurposeCommand:
		return bad("purpose must be %q", PurposeCommand)
	case c.CommandID == uuid.Nil, c.OrganizationID == uuid.Nil, c.HostID == uuid.Nil:
		return bad("command_id, organization_id and host_id must be set")
	}
	switch c.Action {
	case ActionBlock:
		if c.TTLSeconds < MinTTLSeconds || c.TTLSeconds > MaxTTLSeconds {
			return bad("ttl_s must be between %d and %d for %s", MinTTLSeconds, MaxTTLSeconds, ActionBlock)
		}
	case ActionUnblock:
		if c.TTLSeconds != 0 {
			return bad("ttl_s must be 0 for %s", ActionUnblock)
		}
	default:
		return bad("action must be %s or %s", ActionBlock, ActionUnblock)
	}
	if !c.IP.IsValid() || c.IP.Zone() != "" || c.IP.Is4In6() {
		return bad("ip must be one address, without zone, not IPv4-mapped")
	}
	for _, t := range []time.Time{c.IssuedAt, c.ExpiresAt} {
		if t.IsZero() || t.Location() != time.UTC || !t.Equal(t.Truncate(time.Second)) || t.Nanosecond() != 0 {
			return bad("issued_at and expires_at must be UTC to the second")
		}
	}
	if !c.ExpiresAt.After(c.IssuedAt) || c.ExpiresAt.Sub(c.IssuedAt) > CommandLifetime {
		return bad("expires_at must be after issued_at and at most %s later", CommandLifetime)
	}

	return nil
}

// Canonical is the exact byte string that is signed (after SignContext):
// a compact JSON object, keys in this fixed order, no spaces, lowercase
// UUIDs, the IP as netip.Addr.String(), instants as RFC 3339 UTC to the
// second. Every value comes from an alphabet that needs no JSON escaping,
// which validate guarantees, so the encoding is written by hand.
func Canonical(c Command) ([]byte, error) {
	if err := validate(c); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.Grow(320)
	b.WriteString(`{"v":`)
	b.WriteString(strconv.Itoa(c.V))
	b.WriteString(`,"kid":"`)
	b.WriteString(c.Kid)
	b.WriteString(`","purpose":"`)
	b.WriteString(c.Purpose)
	b.WriteString(`","command_id":"`)
	b.WriteString(c.CommandID.String())
	b.WriteString(`","organization_id":"`)
	b.WriteString(c.OrganizationID.String())
	b.WriteString(`","host_id":"`)
	b.WriteString(c.HostID.String())
	b.WriteString(`","action":"`)
	b.WriteString(c.Action)
	b.WriteString(`","ip":"`)
	b.WriteString(c.IP.String())
	b.WriteString(`","ttl_s":`)
	b.WriteString(strconv.Itoa(c.TTLSeconds))
	b.WriteString(`,"issued_at":"`)
	b.WriteString(c.IssuedAt.Format(timeLayout))
	b.WriteString(`","expires_at":"`)
	b.WriteString(c.ExpiresAt.Format(timeLayout))
	b.WriteString(`"}`)

	return b.Bytes(), nil
}

// wirePayload is the JSON shape; pointers tell a missing field from a zero.
type wirePayload struct {
	V              *int    `json:"v"`
	Kid            *string `json:"kid"`
	Purpose        *string `json:"purpose"`
	CommandID      *string `json:"command_id"`
	OrganizationID *string `json:"organization_id"`
	HostID         *string `json:"host_id"`
	Action         *string `json:"action"`
	IP             *string `json:"ip"`
	TTLSeconds     *int    `json:"ttl_s"`
	IssuedAt       *string `json:"issued_at"`
	ExpiresAt      *string `json:"expires_at"`
}

// ParsePayload decodes a stored payload strictly: one JSON object, every
// field present, no other field, every value in its canonical form, then
// the bounds of Canonical. The payload column is JSONB (Postgres reorders
// the keys), so a signature is always checked on
// Canonical(ParsePayload(payload)), never on the bytes received.
func ParsePayload(raw []byte) (Command, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var w wirePayload
	if err := dec.Decode(&w); err != nil {
		return Command{}, bad("not a command object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Command{}, bad("trailing data after the command object")
	}
	if w.V == nil || w.Kid == nil || w.Purpose == nil || w.CommandID == nil || w.OrganizationID == nil ||
		w.HostID == nil || w.Action == nil || w.IP == nil || w.TTLSeconds == nil || w.IssuedAt == nil || w.ExpiresAt == nil {
		return Command{}, bad("a required field is missing")
	}

	c := Command{V: *w.V, Kid: *w.Kid, Purpose: *w.Purpose, Action: *w.Action, TTLSeconds: *w.TTLSeconds}
	var err error
	if c.CommandID, err = canonicalUUID(*w.CommandID); err != nil {
		return Command{}, err
	}
	if c.OrganizationID, err = canonicalUUID(*w.OrganizationID); err != nil {
		return Command{}, err
	}
	if c.HostID, err = canonicalUUID(*w.HostID); err != nil {
		return Command{}, err
	}
	ip, err := netip.ParseAddr(*w.IP)
	if err != nil || ip.String() != *w.IP {
		return Command{}, bad("ip is not one address in canonical form")
	}
	c.IP = ip
	if c.IssuedAt, err = canonicalTime(*w.IssuedAt); err != nil {
		return Command{}, err
	}
	if c.ExpiresAt, err = canonicalTime(*w.ExpiresAt); err != nil {
		return Command{}, err
	}
	if err := validate(c); err != nil {
		return Command{}, err
	}

	return c, nil
}

func canonicalUUID(s string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil || id.String() != s {
		return uuid.Nil, bad("ids must be lowercase hyphenated UUIDs")
	}

	return id, nil
}

func canonicalTime(s string) (time.Time, error) {
	t, err := time.Parse(timeLayout, s)
	if err != nil || t.Format(timeLayout) != s {
		return time.Time{}, bad("instants must be RFC 3339 UTC to the second")
	}

	return t.UTC(), nil
}

func signedBytes(c Command) ([]byte, error) {
	canonical, err := Canonical(c)
	if err != nil {
		return nil, err
	}

	return append([]byte(SignContext), canonical...), nil
}

// verifySignature checks signature against SignContext + Canonical(c). Any
// failure of the key, the encoding or the signature itself is
// ErrBadSignature; a command outside its bounds is ErrBadPayload.
// (callisto-logs names it Verify; here Verify is the full agent check in
// verify.go.)
func verifySignature(pub ed25519.PublicKey, c Command, signature string) error {
	msg, err := signedBytes(c)
	if err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(pub, msg, sig) {
		return ErrBadSignature
	}

	return nil
}
