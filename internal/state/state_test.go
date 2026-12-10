package state

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

var (
	t0   = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cmdA = uuid.MustParse("11111111-1111-4111-8111-111111111111")
	cmdB = uuid.MustParse("44444444-4444-4444-8444-444444444444")
	host = uuid.MustParse("33333333-3333-4333-8333-333333333333")
	org  = uuid.MustParse("22222222-2222-4222-8222-222222222222")
)

func sample() State {
	s := New(host)
	s.OrganizationID = org
	s.Blocks[cmdA] = Block{
		IP:        netip.MustParseAddr("203.0.113.7"),
		Until:     t0.Add(24 * time.Hour),
		Payload:   json.RawMessage(`{"v":1}`),
		Signature: "c2ln",
		Kid:       "csk-test-1",
	}
	s.Seen[cmdA] = Seen{Until: t0.Add(10 * time.Minute), Status: "succeeded", ExitCode: 0, Output: "applied"}
	return s
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	want := sample()
	if err := want.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.HostID != host || got.OrganizationID != org || len(got.Blocks) != 1 || len(got.Seen) != 1 {
		t.Fatalf("got %+v", got)
	}
	b := got.Blocks[cmdA]
	if b.IP != want.Blocks[cmdA].IP || !b.Until.Equal(want.Blocks[cmdA].Until) || string(b.Payload) != `{"v":1}` || b.Signature != "c2ln" || b.Kid != "csk-test-1" {
		t.Fatalf("block %+v", b)
	}
	if got.Seen[cmdA] != want.Seen[cmdA] {
		t.Fatalf("seen %+v", got.Seen[cmdA])
	}
}

func TestLoadAbsentIsEmpty(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "state.json"))
	if err != nil || s.Blocks == nil || s.Seen == nil || len(s.Blocks) != 0 || s.HostID != uuid.Nil {
		t.Fatalf("got %+v, %v", s, err)
	}
}

func TestCorruptStateStartsEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := sample().Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw[:len(raw)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
	if s.Blocks == nil || s.Seen == nil || len(s.Blocks) != 0 || len(s.Seen) != 0 {
		t.Fatalf("corrupt state must load empty, got %+v", s)
	}
	for _, junk := range []string{"", "null", "[]", `{"blocks":{"not-a-uuid":{}}}`} {
		if err := os.WriteFile(path, []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%q: want ErrCorrupt, got %v", junk, err)
		}
	}
}

func TestSaveIsAtomicAnd0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	s := sample()
	for i := 0; i < 3; i++ {
		if err := s.Save(path); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("temporary files left: %v", names)
	}
}

func TestPrune(t *testing.T) {
	s := New(host)
	s.Blocks[cmdA] = Block{IP: netip.MustParseAddr("203.0.113.7"), Until: t0.Add(time.Minute)}
	s.Blocks[cmdB] = Block{IP: netip.MustParseAddr("203.0.113.8"), Until: t0.Add(-time.Second)}
	s.Seen[cmdA] = Seen{Until: t0.Add(-30 * time.Minute)} // kept: Until + 1 h is ahead
	s.Seen[cmdB] = Seen{Until: t0.Add(-61 * time.Minute)} // dropped
	s.Prune(t0)
	if _, ok := s.Blocks[cmdA]; !ok {
		t.Error("live block pruned")
	}
	if _, ok := s.Blocks[cmdB]; ok {
		t.Error("expired block kept")
	}
	if _, ok := s.Seen[cmdA]; !ok {
		t.Error("seen entry pruned before its margin")
	}
	if _, ok := s.Seen[cmdB]; ok {
		t.Error("old seen entry kept")
	}
}
