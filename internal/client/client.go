// Package client talks to secd, Callisto's agent gateway (/v1/sec/*). The
// host credential travels only in the Authorization header, never in a URL,
// and redirects are never followed.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	// ErrRevoked: 410 {"error":"revoked"}. The only answer that purges.
	ErrRevoked = errors.New("client: host revoked")
	// ErrUnauthorized: 401. Logged and treated as unreachable, never a purge.
	ErrUnauthorized = errors.New("client: credential refused")
	// ErrUnavailable: network failure, 5xx or any unexpected answer.
	ErrUnavailable = errors.New("client: gateway unavailable")
	// ErrInvalidCode: the enrollment code is unknown, used or expired.
	ErrInvalidCode = errors.New("client: invalid enrollment code")
	// ErrConflict: 409, the claim token no longer matches.
	ErrConflict = errors.New("client: conflict")
)

// Timeout bounds every request, above the 20 s long-poll.
const Timeout = 30 * time.Second

// WaitSeconds is the long-poll asked for on claim.
const WaitSeconds = 20

// MaxOutput is the longest result output secd accepts.
const MaxOutput = 2000

const maxResponse = 1 << 20

var (
	credentialPattern = regexp.MustCompile(`^csh_[0-9a-f]{64}$`)
	versionPattern    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
)

// Claimed is one command handed out by secd.
type Claimed struct {
	ID           uuid.UUID       `json:"id"`
	Payload      json.RawMessage `json:"payload"`
	Signature    string          `json:"signature"`
	SigningKeyID string          `json:"signing_key_id"`
	ClaimToken   uuid.UUID       `json:"claim_token"`
}

// API is what the agent needs from secd.
type API interface {
	Claim(ctx context.Context, agentState string) ([]Claimed, error)
	Result(ctx context.Context, id, claimToken uuid.UUID, status string, exitCode int, output string) error
	Blocks(ctx context.Context) ([]uuid.UUID, error)
	Revoke(ctx context.Context) error
}

// Client is the HTTP implementation of API.
type Client struct {
	HTTP       *http.Client
	base       string
	credential string
	version    string
}

var _ API = (*Client)(nil)

// httpClient replaces the default HTTP client in tests of Enroll.
var httpClient *http.Client

func newHTTPClient() *http.Client {
	if httpClient != nil {
		return httpClient
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{
		Timeout:   Timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// AgentVersion maps a build version to the shape secd accepts: "dev" and
// other non-semver strings become 0.0.0-dev.
func AgentVersion(v string) string {
	v = strings.TrimPrefix(v, "v")
	if versionPattern.MatchString(v) && len(v) <= 32 {
		return v
	}
	return "0.0.0-dev"
}

func baseURL(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("client: endpoint must be an https URL")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), nil
}

// New returns a client for endpoint (https only) with the host credential.
func New(endpoint, credential, version string) (*Client, error) {
	base, err := baseURL(endpoint)
	if err != nil {
		return nil, err
	}
	if !credentialPattern.MatchString(credential) {
		return nil, errors.New("client: malformed host credential")
	}
	c := &Client{HTTP: newHTTPClient(), base: base, credential: credential, version: AgentVersion(version)}
	c.HTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c.HTTP.Timeout == 0 {
		c.HTTP.Timeout = Timeout
	}
	return c, nil
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	return do(ctx, c.HTTP, method, c.base+path, c.version, "Bearer "+c.credential, body, out)
}

func do(ctx context.Context, hc *http.Client, method, u, version, auth string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return fmt.Errorf("%w: building the request", ErrUnavailable)
	}
	req.Header.Set("User-Agent", "callisto-sec/"+version)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := hc.Do(req)
	if err != nil {
		// The error text may carry the URL but never the credential (header only).
		return fmt.Errorf("%w: %s", ErrUnavailable, transportReason(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("%w: reading the response", ErrUnavailable)
	}
	switch {
	case resp.StatusCode == http.StatusGone:
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error == "revoked" {
			return ErrRevoked
		}
		return fmt.Errorf("%w: status 410", ErrUnavailable)
	case resp.StatusCode == http.StatusUnauthorized:
		var e struct {
			Error string `json:"error"`
		}
		if auth == "" && json.Unmarshal(raw, &e) == nil && e.Error == "invalid_code" {
			return ErrInvalidCode
		}
		return ErrUnauthorized
	case resp.StatusCode == http.StatusConflict:
		return ErrConflict
	case resp.StatusCode == http.StatusTooManyRequests:
		return rateLimited(resp.Header.Get("Retry-After"), time.Now())
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return fmt.Errorf("%w: status %d", ErrUnavailable, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%w: malformed response", ErrUnavailable)
	}
	return nil
}

// MaxRetryAfterHeader bounds the Retry-After value read from a 429; the
// agent caps the wait it actually takes far lower (agent.MaxRetryAfter).
const MaxRetryAfterHeader = time.Hour

// RateLimitedError is a 429. It is ErrUnavailable (errors.Is) and carries
// the server's Retry-After. HasRetryAfter is false when the header is
// absent, unreadable or a date already past.
type RateLimitedError struct {
	RetryAfter    time.Duration
	HasRetryAfter bool
}

func (e *RateLimitedError) Error() string {
	return ErrUnavailable.Error() + ": too many attempts, retry later"
}

func (e *RateLimitedError) Unwrap() error { return ErrUnavailable }

// rateLimited reads Retry-After as delta-seconds or an HTTP date.
func rateLimited(v string, now time.Time) *RateLimitedError {
	v = strings.TrimSpace(v)
	if v == "" {
		return &RateLimitedError{}
	}
	if v[0] >= '0' && v[0] <= '9' {
		n, err := strconv.ParseUint(v, 10, 64)
		switch {
		case err != nil && errors.Is(err, strconv.ErrRange) && strings.Trim(v, "0123456789") == "":
			return &RateLimitedError{RetryAfter: MaxRetryAfterHeader, HasRetryAfter: true}
		case err != nil:
			return &RateLimitedError{}
		case n > uint64(MaxRetryAfterHeader/time.Second):
			return &RateLimitedError{RetryAfter: MaxRetryAfterHeader, HasRetryAfter: true}
		}
		return &RateLimitedError{RetryAfter: time.Duration(n) * time.Second, HasRetryAfter: true}
	}
	t, err := http.ParseTime(v)
	if err != nil || !t.After(now) {
		return &RateLimitedError{}
	}
	return &RateLimitedError{RetryAfter: min(t.Sub(now), MaxRetryAfterHeader), HasRetryAfter: true}
}

func transportReason(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Timeout() {
		return "timeout"
	}
	return "connection failed"
}

// Claim long-polls secd for signed commands.
func (c *Client) Claim(ctx context.Context, agentState string) ([]Claimed, error) {
	var out struct {
		Commands []Claimed `json:"commands"`
	}
	body := map[string]any{"agent_version": c.version, "agent_state": agentState, "wait_s": WaitSeconds}
	if err := c.do(ctx, http.MethodPost, "/v1/sec/commands/claim", body, &out); err != nil {
		return nil, err
	}
	return out.Commands, nil
}

// Result reports the outcome of a command.
func (c *Client) Result(ctx context.Context, id, claimToken uuid.UUID, status string, exitCode int, output string) error {
	if len(output) > MaxOutput {
		output = output[:MaxOutput]
	}
	body := map[string]any{"claim_token": claimToken.String(), "status": status, "exit_code": exitCode, "output": output}
	return c.do(ctx, http.MethodPost, "/v1/sec/commands/"+id.String()+"/result", body, &struct{}{})
}

// Blocks returns the ids of the blocks still active on the server side.
func (c *Client) Blocks(ctx context.Context) ([]uuid.UUID, error) {
	var out struct {
		BlockIDs []uuid.UUID `json:"block_ids"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/sec/blocks", nil, &out); err != nil {
		return nil, err
	}
	if out.BlockIDs == nil {
		return nil, fmt.Errorf("%w: malformed response", ErrUnavailable)
	}
	return out.BlockIDs, nil
}

// Revoke asks secd to revoke this host (uninstall).
func (c *Client) Revoke(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/sec/revoke", nil, nil)
}

// ErrNoOrganization: the enroll response does not say which organization
// the host enrolled into. The agent refuses to enroll without it: the
// organization is pinned at enrolment, never taken from a command.
var ErrNoOrganization = errors.New("client: the enrollment response carries no organization_id (the Callisto gateway is out of date); nothing was enrolled")

// Enrollment is the host identity secd hands out once.
type Enrollment struct {
	HostID uuid.UUID
	// OrganizationID is the organization the host enrolled into, always
	// present and non-nil; every command must name it.
	OrganizationID uuid.UUID
	Credential     string
}

// strictUUID accepts only the lowercase hyphenated form of a non-nil UUID.
func strictUUID(s string) (uuid.UUID, bool) {
	id, err := uuid.Parse(s)
	if err != nil || id == uuid.Nil || id.String() != s {
		return uuid.Nil, false
	}
	return id, true
}

// Enroll trades a one-time enrollment code for a host identity. The code is
// never put in an error or a log.
func Enroll(ctx context.Context, endpoint, code, hostName, version string) (Enrollment, error) {
	base, err := baseURL(endpoint)
	if err != nil {
		return Enrollment{}, err
	}
	v := AgentVersion(version)
	var out struct {
		HostID         string          `json:"host_id"`
		Credential     string          `json:"credential"`
		OrganizationID json.RawMessage `json:"organization_id"`
	}
	body := map[string]any{"code": code, "host_name": hostName, "agent_version": v}
	if err := do(ctx, newHTTPClient(), http.MethodPost, base+"/v1/sec/enroll", v, "", body, &out); err != nil {
		return Enrollment{}, err
	}
	malformed := fmt.Errorf("%w: malformed enrollment response", ErrUnavailable)
	hostID, ok := strictUUID(out.HostID)
	if !ok || !credentialPattern.MatchString(out.Credential) {
		return Enrollment{}, malformed
	}
	if out.OrganizationID == nil {
		return Enrollment{}, ErrNoOrganization
	}
	var s string // a strict UUID string; null, a number or "" are malformed
	if err := json.Unmarshal(out.OrganizationID, &s); err != nil {
		return Enrollment{}, malformed
	}
	org, ok := strictUUID(s)
	if !ok {
		return Enrollment{}, malformed
	}
	return Enrollment{HostID: hostID, OrganizationID: org, Credential: out.Credential}, nil
}
