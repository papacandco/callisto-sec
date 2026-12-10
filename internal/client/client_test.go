package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
)

const testCredential = "csh_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func newTestClient(t *testing.T, h http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, testCredential, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP.Transport = srv.Client().Transport
	return c, srv
}

func TestClientMapsStatuses(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   error
	}{
		{410, `{"error":"revoked"}`, ErrRevoked},
		{410, `{"error":"gone"}`, ErrUnavailable}, // only the exact revoked body purges
		{401, `{"error":"unauthorized"}`, ErrUnauthorized},
		{503, ``, ErrUnavailable},
		{500, `oops`, ErrUnavailable},
		{409, `{"error":"conflict"}`, ErrConflict},
	}
	for _, c := range cases {
		cl, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.body)
		})
		_, err := cl.Claim(context.Background(), "active")
		if !errors.Is(err, c.want) {
			t.Errorf("%d %s: got %v, want %v", c.status, c.body, err, c.want)
		}
		err = cl.Result(context.Background(), uuid.New(), uuid.New(), "succeeded", 0, "applied")
		if !errors.Is(err, c.want) {
			t.Errorf("result %d %s: got %v, want %v", c.status, c.body, err, c.want)
		}
	}

	// A cut connection is "unavailable".
	cl, srv := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {})
	srv.Close()
	if _, err := cl.Blocks(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("closed server: got %v", err)
	}
	cl, _ = newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		conn, _, _ := hj.Hijack()
		_ = conn.Close()
	})
	if err := cl.Revoke(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("cut connection: got %v", err)
	}
}

func TestClientNeverPutsTheCredentialInTheURL(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	cl, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.RequestURI+" "+r.Header.Get("Authorization")+" "+r.Header.Get("User-Agent"))
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/claim"):
			_, _ = io.WriteString(w, `{"commands":[]}`)
		case strings.HasSuffix(r.URL.Path, "/blocks"):
			_, _ = io.WriteString(w, `{"block_ids":[]}`)
		case strings.HasSuffix(r.URL.Path, "/revoke"):
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	})
	ctx := context.Background()
	if _, err := cl.Claim(ctx, "active"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Result(ctx, uuid.New(), uuid.New(), "succeeded", 0, "applied"); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Blocks(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cl.Revoke(ctx); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 4 {
		t.Fatalf("requests: %v", seen)
	}
	for _, s := range seen {
		uri, rest, _ := strings.Cut(s, " ")
		if strings.Contains(uri, "csh_") || strings.Contains(uri, "credential") {
			t.Errorf("credential in URL: %s", uri)
		}
		if !strings.HasPrefix(rest, "Bearer "+testCredential+" callisto-sec/1.2.3") {
			t.Errorf("headers: %q", rest)
		}
	}
}

func TestClientClaimDecodesCommands(t *testing.T) {
	id, tok := uuid.New(), uuid.New()
	var body map[string]any
	cl, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/sec/commands/claim" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = io.WriteString(w, `{"commands":[{"id":"`+id.String()+`","payload":{"v":1},"signature":"c2ln","signing_key_id":"csk-test-1","claim_token":"`+tok.String()+`"}]}`)
	})
	got, err := cl.Claim(context.Background(), "disabled")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != id || got[0].ClaimToken != tok || string(got[0].Payload) != `{"v":1}` || got[0].Signature != "c2ln" || got[0].SigningKeyID != "csk-test-1" {
		t.Fatalf("got %+v", got)
	}
	if body["agent_state"] != "disabled" || body["agent_version"] != "1.2.3" || body["wait_s"] != float64(20) {
		t.Fatalf("claim body %v", body)
	}
}

func TestClientResultAndBlocks(t *testing.T) {
	id, tok, b := uuid.New(), uuid.New(), uuid.New()
	var result map[string]any
	cl, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sec/commands/" + id.String() + "/result":
			_ = json.NewDecoder(r.Body).Decode(&result)
			_, _ = io.WriteString(w, `{}`)
		case "/v1/sec/blocks":
			if r.Method != http.MethodGet {
				t.Errorf("blocks method %s", r.Method)
			}
			_, _ = io.WriteString(w, `{"block_ids":["`+b.String()+`"]}`)
		default:
			t.Errorf("unexpected %s", r.URL.Path)
		}
	})
	long := strings.Repeat("x", 3000)
	if err := cl.Result(context.Background(), id, tok, "failed", 1, long); err != nil {
		t.Fatal(err)
	}
	if result["claim_token"] != tok.String() || result["status"] != "failed" || result["exit_code"] != float64(1) || len(result["output"].(string)) != 2000 {
		t.Fatalf("result body %v", result)
	}
	ids, err := cl.Blocks(context.Background())
	if err != nil || len(ids) != 1 || ids[0] != b {
		t.Fatalf("blocks %v %v", ids, err)
	}
}

func TestEnroll(t *testing.T) {
	host := uuid.New()
	var body map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sec/enroll" || r.Header.Get("Authorization") != "" {
			t.Errorf("%s auth=%q", r.URL.Path, r.Header.Get("Authorization"))
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["code"] == "CSE-BAD" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid_code"}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"host_id":"`+host.String()+`","credential":"`+testCredential+`"}`)
	}))
	t.Cleanup(srv.Close)
	httpClient = srv.Client()
	t.Cleanup(func() { httpClient = nil })

	id, cred, err := Enroll(context.Background(), srv.URL, "CSE-0123456789ABCDEFGHJKMNPQRS", "web-1", "dev")
	if err != nil || id != host || cred != testCredential {
		t.Fatalf("got %v %q %v", id, cred, err)
	}
	if body["host_name"] != "web-1" || body["agent_version"] != "0.0.0-dev" {
		t.Fatalf("body %v", body)
	}
	if _, _, err := Enroll(context.Background(), srv.URL, "CSE-BAD", "web-1", "1.0.0"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("bad code: %v", err)
	}
	if strings.Contains(fmtErr(Enroll(context.Background(), srv.URL, "CSE-BAD", "web-1", "1.0.0")), "CSE-") {
		t.Fatal("the enrollment code leaked into an error")
	}
}

func fmtErr(_ uuid.UUID, _ string, err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestNewRefusesPlainHTTP(t *testing.T) {
	if _, err := New("http://logs.example.com", testCredential, "1.0.0"); err == nil {
		t.Fatal("plain http accepted")
	}
	if _, err := New("https://logs.example.com", "pk_abc", "1.0.0"); err == nil {
		t.Fatal("a non-host credential accepted")
	}
}
