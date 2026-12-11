package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ReleaseIdentity is the only certificate identity a release signature may
// carry: the release workflow of this repository, on a vX.Y.Z tag.
const ReleaseIdentity = `^https://github.com/papacandco/callisto-sec/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$`

func workflows(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflow found: %v", err)
	}
	out := map[string]string{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = string(raw)
	}
	return out
}

var (
	usesLine = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*(\S+)(.*)$`)
	// owner/repo[/path]@<40 hex> # vX.Y.Z
	pinnedAction = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$`)
	tagComment   = regexp.MustCompile(`^\s+#\s*v[0-9]+\.[0-9]+\.[0-9]+\s*$`)
)

// TestActionsArePinnedByCommit: a mutable tag lets an upstream compromise run
// in a job that can mint an OIDC token and publish a release.
func TestActionsArePinnedByCommit(t *testing.T) {
	for name, body := range workflows(t) {
		for i, line := range strings.Split(body, "\n") {
			m := usesLine.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if strings.HasPrefix(m[1], "docker://") || strings.HasPrefix(m[1], "./") {
				t.Errorf("%s:%d: %s: only actions pinned by commit are allowed", name, i+1, m[1])
				continue
			}
			if !pinnedAction.MatchString(m[1]) || !tagComment.MatchString(m[2]) {
				t.Errorf("%s:%d: %q must be owner/repo@<full commit sha> # vX.Y.Z", name, i+1, strings.TrimSpace(line))
			}
		}
	}
}

func TestWorkflowPermissionsDefaultToNone(t *testing.T) {
	for name, body := range workflows(t) {
		if !strings.Contains(body, "\npermissions: {}\n") {
			t.Errorf("%s: top-level permissions must be {} (each job asks for what it needs)", name)
		}
	}
}

func TestReleaseBuildsOnlyReviewedMain(t *testing.T) {
	body := workflows(t)["release.yml"]
	if !regexp.MustCompile(`git merge-base --is-ancestor "\$sha" origin/main`).MatchString(body) {
		t.Error("release.yml must refuse a tag whose commit is not an ancestor of origin/main")
	}
	gate := strings.Index(body, "merge-base --is-ancestor")
	build := strings.Index(body, "goreleaser/goreleaser-action@")
	if gate < 0 || build < 0 || gate > build {
		t.Error("the ancestry check must run before the build")
	}
	if !regexp.MustCompile(`(?m)^\s+version: "v[0-9]+\.[0-9]+\.[0-9]+"$`).MatchString(body) {
		t.Error("goreleaser must be pinned to an exact version")
	}
}

// TestCosignIdentityIsTheReleaseWorkflow: any other workflow or ref of the
// repository must not be able to produce an accepted signature.
func TestCosignIdentityIsTheReleaseWorkflow(t *testing.T) {
	ps1, err := os.ReadFile("../install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	// install.ps1 passes $Identity to cosign; it must be the release identity.
	if m := regexp.MustCompile(`(?m)^\$Identity = '([^']*)'\r?$`).FindSubmatch(ps1); m == nil || string(m[1]) != ReleaseIdentity {
		t.Errorf("install.ps1: $Identity must be %q", ReleaseIdentity)
	}
	if !strings.Contains(string(ps1), "--certificate-identity-regexp $Identity") {
		t.Error("install.ps1: cosign must verify against $Identity")
	}
	re := regexp.MustCompile(`--certificate-identity-regexp\s+'([^']*)'`)
	for _, f := range []string{"../install.sh", "../README.md", "../SECURITY.md"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
			if m[1] != ReleaseIdentity {
				t.Errorf("%s: identity %q, want %q", f, m[1], ReleaseIdentity)
			}
		}
		if strings.Contains(string(raw), "--certificate-identity-regexp") && !strings.Contains(string(raw), ReleaseIdentity) {
			t.Errorf("%s: cosign identity not pinned", f)
		}
	}
	id := regexp.MustCompile(ReleaseIdentity)
	for _, s := range []string{
		"https://github.com/papacandco/callisto-sec/.github/workflows/ci.yml@refs/tags/v1.2.3",
		"https://github.com/papacandco/callisto-sec/.github/workflows/release.yml@refs/heads/main",
		"https://github.com/papacandco/callisto-sec/.github/workflows/release.yml@refs/tags/v1.2.3-rc1",
		"https://github.com/papacandco/callisto-sec/.github/workflowsXrelease.yml@refs/tags/v1.2.3",
		"https://github.com/papacandco/callisto-sec-fork/.github/workflows/release.yml@refs/tags/v1.2.3",
	} {
		if id.MatchString(s) {
			t.Errorf("identity accepts %s", s)
		}
	}
	if !id.MatchString("https://github.com/papacandco/callisto-sec/.github/workflows/release.yml@refs/tags/v1.2.3") {
		t.Error("identity refuses the release workflow")
	}
}

// TestReleaseFillsEveryInstallerPlaceholder: a placeholder the release does
// not substitute ships an installer that cannot verify its archive.
func TestReleaseFillsEveryInstallerPlaceholder(t *testing.T) {
	body := workflows(t)["release.yml"]
	placeholder := regexp.MustCompile(`__[A-Z0-9_]+__`)
	for _, f := range []string{"install.sh", "install.ps1"} {
		raw, err := os.ReadFile(filepath.Join("..", f))
		if err != nil {
			t.Fatal(err)
		}
		found := placeholder.FindAllString(string(raw), -1)
		if len(found) == 0 {
			t.Errorf("%s: no placeholder found", f)
		}
		for _, p := range found {
			if !strings.Contains(body, "s/"+p+"/") {
				t.Errorf("%s: release.yml never substitutes %s", f, p)
			}
		}
		if !strings.Contains(body, " "+f+" > out/"+f) {
			t.Errorf("release.yml must write out/%s from %s", f, f)
		}
	}
	for _, archive := range []string{
		"linux_amd64.tar.gz", "linux_arm64.tar.gz",
		"darwin_amd64.tar.gz", "darwin_arm64.tar.gz",
		"windows_amd64.zip", "windows_arm64.zip",
	} {
		if !strings.Contains(body, "sum "+archive) {
			t.Errorf("release.yml never hashes the %s archive", archive)
		}
	}
	if !strings.Contains(body, "out/install.ps1 dist/checksums.txt.sig") {
		t.Error("release.yml must upload install.ps1")
	}
}
