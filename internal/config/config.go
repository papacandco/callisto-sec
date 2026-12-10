// Package config reads /etc/callisto-sec/config.toml with a strict reader of
// a few keys (no TOML library): lines `key = "text"` or `key = integer`,
// `#` comments, unknown or duplicate keys refused. The file holds no secret.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Compiled ceilings: the local file can only lower them.
const (
	CeilingActive    = 5000
	CeilingPerMinute = 60
)

// Config is the agent's settings.
type Config struct {
	Endpoint     string // https only, scheme://host[:port]
	MaxActive    int    // 1..5000, default 500
	MaxPerMinute int    // 1..60, default 60
}

// Defaults returns the built-in settings.
func Defaults() Config {
	return Config{Endpoint: "https://logs.callistosignal.com", MaxActive: 500, MaxPerMinute: CeilingPerMinute}
}

// Load reads path. Absent → Defaults(), nil.
func Load(path string) (Config, error) {
	cfg := Defaults()
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		key, rest, ok := strings.Cut(line, "=")
		if !ok {
			return Config{}, fmt.Errorf("config: line %d: expected key = value", n)
		}
		key = strings.TrimSpace(key)
		value, isString, err := parseValue(strings.TrimSpace(rest))
		if err != nil {
			return Config{}, fmt.Errorf("config: line %d: %w", n, err)
		}
		if seen[key] {
			return Config{}, fmt.Errorf("config: line %d: duplicate key %q", n, key)
		}
		seen[key] = true
		switch key {
		case "endpoint":
			if !isString {
				return Config{}, fmt.Errorf("config: line %d: endpoint must be a string", n)
			}
			cfg.Endpoint = value
		case "max_active", "max_per_minute":
			if isString {
				return Config{}, fmt.Errorf("config: line %d: %s must be an integer", n, key)
			}
			v, err := strconv.Atoi(value)
			if err != nil {
				return Config{}, fmt.Errorf("config: line %d: %s must be an integer", n, key)
			}
			if key == "max_active" {
				cfg.MaxActive = v
			} else {
				cfg.MaxPerMinute = v
			}
		default:
			return Config{}, fmt.Errorf("config: line %d: unknown key %q", n, key)
		}
	}
	if err := sc.Err(); err != nil {
		return Config{}, err
	}
	return cfg, cfg.validate()
}

// parseValue reads `"text"` or an integer, optionally followed by a comment.
func parseValue(s string) (value string, isString bool, err error) {
	if strings.HasPrefix(s, `"`) {
		end := strings.IndexByte(s[1:], '"')
		if end < 0 {
			return "", false, errors.New("unterminated string")
		}
		value = s[1 : 1+end]
		if strings.ContainsAny(value, "\\\x00\r\n\t") {
			return "", false, errors.New("escapes and control characters are not supported")
		}
		if err := trailing(s[2+end:]); err != nil {
			return "", false, err
		}
		return value, true, nil
	}
	tok := s
	if i := strings.IndexAny(s, " \t#"); i >= 0 {
		tok = s[:i]
		if err := trailing(s[i:]); err != nil {
			return "", false, err
		}
	}
	if tok == "" {
		return "", false, errors.New("missing value")
	}
	for _, r := range tok {
		if r < '0' || r > '9' {
			return "", false, errors.New("value must be a quoted string or a non-negative integer")
		}
	}
	return tok, false, nil
}

func trailing(s string) error {
	s = strings.TrimSpace(s)
	if s == "" || s[0] == '#' {
		return nil
	}
	return errors.New("unexpected text after the value")
}

func (c Config) validate() error {
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return errors.New("config: endpoint must be https://host[:port] with no user, path or query")
	}
	if c.MaxActive < 1 || c.MaxActive > CeilingActive {
		return fmt.Errorf("config: max_active must be between 1 and %d", CeilingActive)
	}
	if c.MaxPerMinute < 1 || c.MaxPerMinute > CeilingPerMinute {
		return fmt.Errorf("config: max_per_minute must be between 1 and %d", CeilingPerMinute)
	}
	return nil
}
