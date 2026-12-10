package verify

import (
	"errors"
	"strings"
	"testing"
)

func TestCanonicalMatchesTheVectors(t *testing.T) {
	for _, v := range loadVectors(t).Vectors {
		cmd, err := ParsePayload(v.Command)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		got, err := Canonical(cmd)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if string(got) != v.Canonical {
			t.Fatalf("%s:\n got %s\nwant %s", v.Name, got, v.Canonical)
		}
	}
}

func TestParseRejectsNonCanonicalForms(t *testing.T) {
	base := loadVectors(t).Vectors[0].Canonical
	cases := map[string][2]string{
		"uppercase uuid":   {`"11111111-1111-4111-8111-111111111111"`, `"11111111-1111-4111-8111-11111111111A"`},
		"nil uuid":         {`"33333333-3333-4333-8333-333333333333"`, `"00000000-0000-0000-0000-000000000000"`},
		"braced uuid":      {`"22222222-2222-4222-8222-222222222222"`, `"{22222222-2222-4222-8222-222222222222}"`},
		"non canonical ip": {`"203.0.113.7"`, `"203.000.113.7"`},
		"mapped ip":        {`"203.0.113.7"`, `"::ffff:203.0.113.7"`},
		"cidr":             {`"203.0.113.7"`, `"203.0.113.0/24"`},
		"offset time":      {`"2026-12-10T12:00:00Z"`, `"2026-12-10T13:00:00+01:00"`},
		"fractional time":  {`"2026-12-10T12:10:00Z"`, `"2026-12-10T12:10:00.5Z"`},
		"ttl too short":    {`"ttl_s":86400`, `"ttl_s":59`},
		"ttl too long":     {`"ttl_s":86400`, `"ttl_s":2592001`},
		"lifetime > 10m":   {`"expires_at":"2026-12-10T12:10:00Z"`, `"expires_at":"2026-12-10T12:10:01Z"`},
		"unknown action":   {`"block_ip"`, `"allow_ip"`},
		"version 2":        {`"v":1`, `"v":2`},
		"purpose":          {`"purpose":"command"`, `"purpose":"x"`},
		"kid shape":        {`"kid":"csk-test-1"`, `"kid":"CSK"`},
		"unknown field":    {`"v":1,`, `"v":1,"cmd":"x",`},
		"missing field":    {`"ttl_s":86400,`, ``},
	}
	for name, c := range cases {
		payload := strings.Replace(base, c[0], c[1], 1)
		if payload == base {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := ParsePayload([]byte(payload)); !errors.Is(err, ErrBadPayload) {
			t.Errorf("%s: want ErrBadPayload, got %v", name, err)
		}
	}
	if _, err := ParsePayload([]byte(base + `{}`)); !errors.Is(err, ErrBadPayload) {
		t.Errorf("trailing data: got %v", err)
	}
}
