package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigStrict(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg != Defaults() || cfg.Endpoint != "https://logs.callistosignal.com" || cfg.MaxActive != 500 || cfg.MaxPerMinute != 60 {
		t.Fatalf("defaults: %+v", cfg)
	}

	cfg, err = Load(write(t, `# Callisto
endpoint = "https://staging.example.com"   # comment
max_active = 1000

max_per_minute = 30
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Endpoint != "https://staging.example.com" || cfg.MaxActive != 1000 || cfg.MaxPerMinute != 30 {
		t.Fatalf("got %+v", cfg)
	}

	bad := map[string]string{
		"unknown key":         `colour = "red"`,
		"http endpoint":       `endpoint = "http://logs.callistosignal.com"`,
		"endpoint userinfo":   `endpoint = "https://user:pw@logs.callistosignal.com"`,
		"endpoint query":      `endpoint = "https://logs.callistosignal.com/?x=1"`,
		"endpoint path":       `endpoint = "https://logs.callistosignal.com/v1"`,
		"max_active 6000":     `max_active = 6000`,
		"max_active 0":        `max_active = 0`,
		"max_per_minute 61":   `max_per_minute = 61`,
		"string for int":      `max_active = "500"`,
		"int for string":      `endpoint = 5`,
		"unterminated string": `endpoint = "https://x`,
		"escape":              "endpoint = \"https://a\\tb.com\"",
		"no equals":           `endpoint "https://x.com"`,
		"duplicate":           "max_active = 1\nmax_active = 2",
		"table header":        `[agent]`,
		"trailing junk":       `max_active = 5 6`,
	}
	for name, content := range bad {
		if _, err := Load(write(t, content)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "pw@") {
			t.Errorf("%s: error leaks the value: %v", name, err)
		}
	}
}
