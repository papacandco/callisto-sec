package verify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// vectorFile is testdata/sign-vectors.json, copied byte for byte from
// callisto-logs internal/sec/testdata (never regenerated here).
type vectorFile struct {
	SeedHex      string `json:"seed_hex"`
	Kid          string `json:"kid"`
	PublicKeyB64 string `json:"public_key_b64"`
	Vectors      []struct {
		Name      string          `json:"name"`
		Command   json.RawMessage `json:"command"`
		Canonical string          `json:"canonical"`
		Signature string          `json:"signature"`
	} `json:"vectors"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "sign-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Vectors) < 3 {
		t.Fatalf("want at least 3 vectors, got %d", len(v.Vectors))
	}
	return v
}
