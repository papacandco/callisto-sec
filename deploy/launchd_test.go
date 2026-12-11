package deploy

import (
	"bytes"
	"encoding/xml"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/papacandco/callisto-sec/internal/pf"
)

// plistDict reads the top-level <dict> of a property list into key → raw
// value: a <string> or <integer> gives its text, <true/>/<false/> gives
// "true"/"false", a nested <dict> or <array> gives its inner XML.
func plistDict(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	var doc struct {
		Dict struct {
			Inner []byte `xml:",innerxml"`
		} `xml:"dict"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("plist: %v", err)
	}
	dec := xml.NewDecoder(bytes.NewReader(doc.Dict.Inner))
	out := map[string]string{}
	key := ""
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var v struct {
			Inner []byte `xml:",innerxml"`
		}
		if err := dec.DecodeElement(&v, &start); err != nil {
			t.Fatalf("plist: %v", err)
		}
		switch name := start.Name.Local; {
		case name == "key":
			key = string(v.Inner)
			if _, dup := out[key]; dup {
				t.Errorf("plist: duplicate key %s", key)
			}
		case key == "":
			t.Fatalf("plist: <%s> without a key", name)
		case name == "true" || name == "false":
			out[key], key = name, ""
		default:
			out[key], key = strings.TrimSpace(string(v.Inner)), ""
		}
	}
	return out
}

func TestLaunchDaemon(t *testing.T) {
	raw, err := os.ReadFile("com.callisto.sec.plist")
	if err != nil {
		t.Fatal(err)
	}
	d := plistDict(t, raw)
	for k, want := range map[string]string{
		"Label":            "com.callisto.sec",
		"RunAtLoad":        "true",
		"ThrottleInterval": "10",
		// 077: the log and anything the agent creates stay root only.
		"Umask": "63",
	} {
		if d[k] != want {
			t.Errorf("%s = %q, want %q", k, d[k], want)
		}
	}
	args := regexp.MustCompile(`<string>([^<]*)</string>`).FindAllStringSubmatch(d["ProgramArguments"], -1)
	if len(args) != 2 || args[0][1] != "/usr/local/bin/callisto-sec" || args[1][1] != "run" {
		t.Errorf("ProgramArguments = %q, want /usr/local/bin/callisto-sec run", d["ProgramArguments"])
	}
	// A revoked agent exits 0 on darwin (platformExitRevoked): launchd must
	// restart every other exit and only that one.
	keep := regexp.MustCompile(`\s+`).ReplaceAllString(d["KeepAlive"], "")
	if keep != "<key>SuccessfulExit</key><false/>" {
		t.Errorf("KeepAlive = %q, want {SuccessfulExit: false}", d["KeepAlive"])
	}
	for _, k := range []string{"UserName", "GroupName", "inetdCompatibility", "Sockets", "MachServices", "EnvironmentVariables"} {
		if _, ok := d[k]; ok {
			t.Errorf("unexpected key %s", k)
		}
	}
}

// TestPfAnchor: the anchor only declares the agent's two tables and drops
// their sources; it never passes, redirects or touches another table.
func TestPfAnchor(t *testing.T) {
	raw, err := os.ReadFile("com.callisto.sec.pf")
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rules = append(rules, strings.Join(strings.Fields(line), " "))
	}
	want := []string{
		"table <" + pf.Table4 + "> persist",
		"table <" + pf.Table6 + "> persist",
		"block drop in quick inet from <" + pf.Table4 + "> to any",
		"block drop in quick inet6 from <" + pf.Table6 + "> to any",
	}
	if strings.Join(rules, "\n") != strings.Join(want, "\n") {
		t.Errorf("anchor rules:\n%s\nwant:\n%s", strings.Join(rules, "\n"), strings.Join(want, "\n"))
	}
}

// TestInstallShLoadsTheAnchor: the anchor name in install.sh is the one the
// agent writes to.
func TestInstallShLoadsTheAnchor(t *testing.T) {
	raw, err := os.ReadFile("../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"\nLABEL=" + pf.Anchor + "\n",
		"\nANCHOR=/etc/pf.anchors/" + pf.Anchor + "\n",
		`printf 'anchor "%s"\n' "$LABEL"`,
		`printf 'load anchor "%s" from "%s"\n' "$LABEL" "$ANCHOR"`,
	} {
		if !strings.Contains(string(raw), s) {
			t.Errorf("install.sh does not contain %s", s)
		}
	}
}
