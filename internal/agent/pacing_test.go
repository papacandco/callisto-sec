//go:build devkeys

package agent

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/papacandco/callisto-sec/internal/client"
)

// pacedAgent is an agent on a fake clock whose sleeps only move that clock
// and are recorded; jitter is off unless the test sets it.
func pacedAgent(t *testing.T, api *fakeAPI) (*Agent, *clock, *[]time.Duration, *bytes.Buffer) {
	t.Helper()
	a, clk := newAgent(t, api, newFW())
	logs := &bytes.Buffer{}
	a.Logger = slog.New(slog.NewTextHandler(logs, nil))
	var sleeps []time.Duration
	a.Sleep = func(_ context.Context, d time.Duration) {
		sleeps = append(sleeps, d)
		clk.now = clk.now.Add(d)
	}
	a.Jitter = func(time.Duration) time.Duration { return 0 }
	return a, clk, &sleeps, logs
}

func secs(ds ...int) []time.Duration {
	out := make([]time.Duration, len(ds))
	for i, d := range ds {
		out[i] = time.Duration(d) * time.Second
	}
	return out
}

func equalDurations(a, b []time.Duration) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestImmediateEmptyClaimsBackOff: a gateway answering at once with nothing
// gets claims at 1 s, then doubling, capped at 30 s, and one log line a
// minute carrying the count.
func TestImmediateEmptyClaimsBackOff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	api := &fakeAPI{}
	api.onClaim = func(n int) {
		if n == 9 {
			cancel()
		}
	}
	a, _, sleeps, logs := pacedAgent(t, api)
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if want := secs(1, 2, 4, 8, 16, 30, 30, 30); !equalDurations(*sleeps, want) {
		t.Fatalf("pauses %v, want %v", *sleeps, want)
	}
	// Nine immediate answers at t = 0, 1, 3, 7, 15, 31, 61, 91, 121 s: logged
	// at 0, at 61 (six answers since the first line) and at 121 (two), not
	// at every claim.
	var lines []string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "gateway answered at once") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 3 || !strings.Contains(lines[0], "immediate_claims=1") ||
		!strings.Contains(lines[1], "immediate_claims=6") || !strings.Contains(lines[2], "immediate_claims=2") {
		t.Fatalf("log lines:\n%s", strings.Join(lines, "\n"))
	}
}

// TestLongPollOrCommandResetsTheBackoff: a claim that waited (a real long
// poll) or that carried a command resets the pacing.
func TestLongPollOrCommandResetsTheBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := signer{t, testKey(t)}
	api := &fakeAPI{claims: [][]client.Claimed{nil, nil, nil, nil, nil, {s.block(target, 3600)}}}
	a, clk, sleeps, _ := pacedAgent(t, api)
	api.onClaim = func(n int) {
		switch n {
		case 4:
			clk.now = clk.now.Add(25 * time.Second) // the gateway held the poll
		case 8:
			cancel()
		}
	}
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	// claims 1-3 immediate (1, 2, 4), 4 long poll (no pause), 5 immediate
	// (1), 6 a command (no pause), 7 immediate (1).
	if want := secs(1, 2, 4, 1, 1); !equalDurations(*sleeps, want) {
		t.Fatalf("pauses %v, want %v", *sleeps, want)
	}
}

// TestJunkCommandsDoNotResetPacing: a gateway answering at once with
// commands that fail verification is an immediate empty answer; only a
// newly verified command resets the pacing.
func TestJunkCommandsDoNotResetPacing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := signer{t, testKey(t)}
	junk := func() []client.Claimed {
		c := s.block(target, 3600)
		c.Signature = s.block(target, 60).Signature // valid base64, wrong signature
		return []client.Claimed{c}
	}
	replayed := s.block(netip.MustParseAddr("203.0.113.9"), 3600)
	api := &fakeAPI{claims: [][]client.Claimed{
		junk(), junk(), junk(), // 1, 2, 4
		{s.block(netip.MustParseAddr("203.0.113.8"), 3600)}, // verified: reset
		junk(),     // 1
		{replayed}, // verified: reset
		{replayed}, // a redelivery decides nothing new: 1
		junk(),     // 2
	}}
	api.onClaim = func(n int) {
		if n == 9 {
			cancel()
		}
	}
	a, _, sleeps, _ := pacedAgent(t, api)
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if want := secs(1, 2, 4, 1, 1, 2); !equalDurations(*sleeps, want) {
		t.Fatalf("pauses %v, want %v", *sleeps, want)
	}
}

// TestRetryAfterOn429: a 429 waits its Retry-After, at least 1 s and at
// most 60 s; any other failure keeps the 10 s error pause.
func TestRetryAfterOn429(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errs := []error{
		&client.RateLimitedError{RetryAfter: 5 * time.Second, HasRetryAfter: true},
		&client.RateLimitedError{RetryAfter: 300 * time.Second, HasRetryAfter: true},
		&client.RateLimitedError{RetryAfter: 0, HasRetryAfter: true}, // "0": not a hot loop
		&client.RateLimitedError{RetryAfter: 1500 * time.Millisecond, HasRetryAfter: true},
		&client.RateLimitedError{}, // 429 without Retry-After
		client.ErrUnavailable,
	}
	api := &fakeAPI{}
	api.onClaim = func(n int) {
		if n > len(errs) {
			cancel()
			api.claimErr = client.ErrUnavailable
			return
		}
		api.claimErr = errs[n-1]
	}
	a, _, sleeps, _ := pacedAgent(t, api)
	a.ErrorPause = DefaultErrorPause
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{5 * time.Second, MaxRetryAfter, MinClaimInterval, 1500 * time.Millisecond, DefaultErrorPause, DefaultErrorPause}
	if !equalDurations(*sleeps, want) {
		t.Fatalf("pauses %v, want %v", *sleeps, want)
	}
}

// TestPauseJitterStaysInBounds: with the default jitter the pause is never
// under 1 s nor over 30 s, and it varies.
func TestPauseJitterStaysInBounds(t *testing.T) {
	a := &Agent{Logger: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}
	a.defaults()
	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		d := a.paceAfter(0, 0)
		if d < MinClaimInterval || d > MaxClaimBackoff {
			t.Fatalf("pause %v out of [%v, %v]", d, MinClaimInterval, MaxClaimBackoff)
		}
		seen[d] = true
		if i%8 == 7 {
			a.paceAfter(MinClaimInterval, 0) // a long poll resets
		}
	}
	if len(seen) < 10 {
		t.Fatalf("no jitter: %d distinct pauses", len(seen))
	}
	if d := a.paceAfter(0, 3); d != 0 {
		t.Fatalf("a claim with commands paused %v", d)
	}
}
