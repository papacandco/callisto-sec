// The subcommand tests rely on Unix ownership (fchown to oneself, planted
// symlinks, Stat_t); the Windows directory protection is a DACL.

//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/papacandco/callisto-sec/internal/client"
	"github.com/papacandco/callisto-sec/internal/nft"
	"github.com/papacandco/callisto-sec/internal/state"
)

const (
	testCode = "CSE-0123456789ABCDEFGHJKMNPQRS"
	testCred = "csh_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)

type fakeFW struct {
	exists       bool
	deletes      int
	selfExpiring bool // pf or WFP: no kernel timeout
}

func (f *fakeFW) KernelExpiry() bool                        { return !f.selfExpiring }
func (f *fakeFW) Ensure() error                             { f.exists = true; return nil }
func (f *fakeFW) Exists() (bool, error)                     { return f.exists, nil }
func (f *fakeFW) Block(netip.Addr, time.Duration) error     { return nil }
func (f *fakeFW) Unblock(netip.Addr) (bool, error)          { return false, nil }
func (f *fakeFW) Management() ([]netip.Prefix, bool, error) { return nil, false, nil }
func (f *fakeFW) Delete() error {
	f.deletes++
	f.exists = false
	return nil
}

type fakeAPI struct {
	revokeErr error
	revokes   int
}

func (f *fakeAPI) Claim(context.Context, string) ([]client.Claimed, error) { return nil, nil }
func (f *fakeAPI) Result(context.Context, uuid.UUID, uuid.UUID, string, int, string) error {
	return nil
}
func (f *fakeAPI) Blocks(context.Context) ([]uuid.UUID, error) { return nil, nil }
func (f *fakeAPI) Revoke(context.Context) error {
	f.revokes++
	return f.revokeErr
}

type env struct {
	dir        string
	fw         *fakeFW
	api        *fakeAPI
	enrollCode string
	newHost    uuid.UUID
	newOrg     uuid.UUID
}

func setup(t *testing.T) *env {
	t.Helper()
	e := &env{dir: t.TempDir(), fw: &fakeFW{exists: true}, api: &fakeAPI{},
		newHost: uuid.MustParse("77777777-7777-4777-8777-777777777777"),
		newOrg:  uuid.MustParse("22222222-2222-4222-8222-222222222222")}
	saved := deps
	t.Cleanup(func() { deps = saved })
	deps.paths = paths{
		Config:     filepath.Join(e.dir, "etc", "config.toml"),
		Disabled:   filepath.Join(e.dir, "etc", "disabled"),
		Credential: filepath.Join(e.dir, "lib", "credential"),
		State:      filepath.Join(e.dir, "lib", "state.json"),
	}
	deps.geteuid = func() int { return 0 }
	deps.getenv = func(string) string { return "" }
	deps.hostname = func() (string, error) { return "web-1", nil }
	deps.newFirewall = func() (nft.Firewall, error) { return e.fw, nil }
	deps.newAPI = func(string, string, string) (client.API, error) { return e.api, nil }
	deps.enroll = func(_ context.Context, _, code, host, _ string) (client.Enrollment, error) {
		e.enrollCode = code
		return client.Enrollment{HostID: e.newHost, OrganizationID: e.newOrg, Credential: testCred}, nil
	}
	// The service user is the test user: fchown to oneself needs no privilege.
	deps.lookupIDs = func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	return e
}

func ownerOf(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Sys().(*syscall.Stat_t).Uid)
}

// plantSymlinks puts, in the state directory the service user can write
// to, links from the credential and the state to files root must never
// hand over (here stand-ins with known content and mode).
func plantSymlinks(t *testing.T, e *env) []string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(deps.paths.State), 0o700); err != nil {
		t.Fatal(err)
	}
	var victims []string
	for _, link := range []string{deps.paths.State, deps.paths.Credential} {
		victim := filepath.Join(e.dir, "victim-"+filepath.Base(link))
		if err := os.WriteFile(victim, []byte("root only\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, link); err != nil {
			t.Fatal(err)
		}
		victims = append(victims, victim)
	}
	return victims
}

func TestEnrollReplacesPlantedSymlinksInsteadOfFollowingThem(t *testing.T) {
	e := setup(t)
	victims := plantSymlinks(t, e)
	if code, out := e.run("enroll", "--code", testCode); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, v := range victims {
		raw, err := os.ReadFile(v)
		info, _ := os.Stat(v)
		if err != nil || string(raw) != "root only\n" || info.Mode().Perm() != 0o640 {
			t.Fatalf("%s touched through the link: %q %v", v, raw, info.Mode())
		}
	}
	for _, p := range []string{deps.paths.State, deps.paths.Credential} {
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, info, err)
		}
	}
}

func TestEnrollRefusesASymlinkedStateDirectory(t *testing.T) {
	e := setup(t)
	elsewhere := filepath.Join(e.dir, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Dir(deps.paths.State)); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.run("enroll", "--code", testCode); code != 1 {
		t.Fatalf("exit %d", code)
	}
	entries, _ := os.ReadDir(elsewhere)
	info, _ := os.Stat(elsewhere)
	if len(entries) != 0 || info.Mode().Perm() != 0o755 {
		t.Fatalf("wrote or changed through the link: %v %v", entries, info.Mode())
	}
}

func TestOwnDirRefusesSymlinkAndForeignOwner(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := ownDir(link, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("symlinked directory accepted")
	}
	if os.Getuid() != 0 {
		// Owned by the test user, who is neither root nor the target user.
		if err := ownDir(real, os.Getuid()+1, os.Getgid()); err == nil {
			t.Fatal("directory of a foreign owner accepted")
		}
	}
	if err := ownDir(real, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(real); info.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", info.Mode())
	}
}

func (e *env) run(args ...string) (int, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String() + errOut.String()
}

func (e *env) enrolled(t *testing.T, host uuid.UUID) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(deps.paths.Credential), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeCredential(deps.paths.Credential, credentialFile{HostID: host, OrganizationID: e.newOrg, Credential: testCred}, -1, -1); err != nil {
		t.Fatal(err)
	}
	st := state.New(host)
	st.OrganizationID = e.newOrg
	st.Blocks[uuid.New()] = state.Block{IP: netip.MustParseAddr("203.0.113.7"), Until: time.Now().Add(time.Hour)}
	if err := st.Save(deps.paths.State); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollReadsTheCodeFromEnvAndNeverPrintsIt(t *testing.T) {
	e := setup(t)
	deps.getenv = func(k string) string {
		if k == "CALLISTO_SEC_ENROLL" {
			return testCode
		}
		return ""
	}
	code, out := e.run("enroll")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if e.enrollCode != testCode {
		t.Fatalf("code sent %q", e.enrollCode)
	}
	if strings.Contains(out, testCode) || strings.Contains(out, "CSE-") || strings.Contains(out, testCred) {
		t.Fatalf("secret printed: %s", out)
	}
	cred, err := readCredential(deps.paths.Credential)
	if err != nil || cred.HostID != e.newHost || cred.Credential != testCred || cred.OrganizationID != e.newOrg {
		t.Fatalf("credential %+v %v", cred, err)
	}
	info, err := os.Stat(deps.paths.Credential)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode %v %v", info.Mode(), err)
	}
	st, err := state.Load(deps.paths.State)
	if err != nil || st.HostID != e.newHost || st.OrganizationID != e.newOrg {
		t.Fatalf("state %+v %v", st, err)
	}
	for _, p := range []string{filepath.Dir(deps.paths.Credential), deps.paths.Credential, deps.paths.State} {
		if ownerOf(t, p) != os.Getuid() {
			t.Fatalf("%s not given to the service user", p)
		}
	}

	// The flag wins over the environment, and a missing code is a usage error.
	e2 := setup(t)
	if code, out := e2.run("enroll", "--code", testCode); code != 0 || strings.Contains(out, testCode) {
		t.Fatalf("flag: %d %s", code, out)
	}
	e3 := setup(t)
	if code, _ := e3.run("enroll"); code != 2 {
		t.Fatalf("no code: exit %d", code)
	}
}

// TestEnrollWithoutOrganizationFails: the organization is mandatory; an
// enroll response without it enrolls nothing and says why.
func TestEnrollWithoutOrganizationFails(t *testing.T) {
	e := setup(t)
	deps.enroll = func(context.Context, string, string, string, string) (client.Enrollment, error) {
		return client.Enrollment{}, client.ErrNoOrganization
	}
	code, out := e.run("enroll", "--code", testCode)
	if code != 1 || !strings.Contains(out, "organization_id") {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, p := range []string{deps.paths.Credential, deps.paths.State} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s written without an organization", p)
		}
	}
	// Even an Enrollment with a nil organization (a broken client) is refused.
	e2 := setup(t)
	e2.newOrg = uuid.Nil
	if code, _ := e2.run("enroll", "--code", testCode); code != 1 {
		t.Fatalf("nil organization: exit %d", code)
	}
	if _, err := os.Stat(deps.paths.Credential); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("credential written with a nil organization")
	}
}

func TestStatusShowsThePinnedOrganization(t *testing.T) {
	e := setup(t)
	if code, out := e.run("enroll", "--code", testCode); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if code, out := e.run("status"); code != 0 || !strings.Contains(out, "organization_id: "+e.newOrg.String()) {
		t.Fatalf("status: %d %s", code, out)
	}
}

func TestEnrollRefusesWithoutRoot(t *testing.T) {
	e := setup(t)
	deps.geteuid = func() int { return 1000 }
	for _, sub := range []string{"enroll", "disable", "enable", "uninstall"} {
		if code, _ := e.run(sub, "--code", testCode); code != 1 {
			t.Errorf("%s as non-root: exit %d", sub, code)
		}
	}
}

func TestEnrollInvalidCode(t *testing.T) {
	e := setup(t)
	deps.enroll = func(context.Context, string, string, string, string) (client.Enrollment, error) {
		return client.Enrollment{}, client.ErrInvalidCode
	}
	code, out := e.run("enroll", "--code", testCode)
	if code != 1 || strings.Contains(out, testCode) {
		t.Fatalf("exit %d: %s", code, out)
	}
	if _, err := os.Stat(deps.paths.Credential); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("credential written after a refused enrollment")
	}
}

func TestEnrollOnAnEnrolledMachineStartsFromScratch(t *testing.T) {
	e := setup(t)
	old := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	e.enrolled(t, old)
	if code, out := e.run("enroll", "--code", testCode); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if e.fw.deletes != 1 {
		t.Fatalf("table not removed (%d)", e.fw.deletes)
	}
	st, err := state.Load(deps.paths.State)
	if err != nil || st.HostID != e.newHost || len(st.Blocks) != 0 {
		t.Fatalf("state %+v %v", st, err)
	}
}

// A refused enrollment on an enrolled machine changes nothing: the code is
// checked by Callisto before the previous table and state go. An old or
// mistyped code in a re-run install line must never lift the blocks in place.
func TestRefusedEnrollmentKeepsTheCurrentOne(t *testing.T) {
	for name, refusal := range map[string]error{
		"invalid code":    client.ErrInvalidCode,
		"unreachable":     client.ErrUnavailable,
		"no organization": client.ErrNoOrganization,
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			old := uuid.MustParse("33333333-3333-4333-8333-333333333333")
			e.enrolled(t, old)
			credBefore, err := os.ReadFile(deps.paths.Credential)
			if err != nil {
				t.Fatal(err)
			}
			deps.enroll = func(context.Context, string, string, string, string) (client.Enrollment, error) {
				return client.Enrollment{}, refusal
			}
			code, out := e.run("enroll", "--code", testCode)
			if code != 1 || strings.Contains(out, "previous enrollment found") {
				t.Fatalf("exit %d: %s", code, out)
			}
			if e.fw.deletes != 0 {
				t.Fatalf("table removed by a refused enrollment (%d)", e.fw.deletes)
			}
			st, err := state.Load(deps.paths.State)
			if err != nil || st.HostID != old || len(st.Blocks) != 1 {
				t.Fatalf("state lost: %+v %v", st, err)
			}
			if credAfter, _ := os.ReadFile(deps.paths.Credential); string(credAfter) != string(credBefore) {
				t.Fatal("credential changed by a refused enrollment")
			}
		})
	}
}

func TestStatusNeverPrintsTheCredential(t *testing.T) {
	e := setup(t)
	host := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	e.enrolled(t, host)
	code, out := e.run("status")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if strings.Contains(out, "csh_") || strings.Contains(out, testCred[4:20]) {
		t.Fatalf("credential printed: %s", out)
	}
	for _, want := range []string{"enrolled: yes", host.String(), "disabled: no", "active blocks: 1", "table: present"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	e2 := setup(t)
	if code, out := e2.run("status"); code != 0 || !strings.Contains(out, "enrolled: no") {
		t.Fatalf("not enrolled: %d %s", code, out)
	}
}

func TestDisableRemovesTheTable(t *testing.T) {
	e := setup(t)
	if code, out := e.run("disable"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if e.fw.deletes != 1 {
		t.Fatal("table not removed")
	}
	if _, err := os.Stat(deps.paths.Disabled); err != nil {
		t.Fatal("flag not written")
	}
	if code, out := e.run("enable"); code != 0 {
		t.Fatalf("enable: exit %d: %s", code, out)
	}
	if _, err := os.Stat(deps.paths.Disabled); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("flag not removed")
	}
	if code, _ := e.run("enable"); code != 0 {
		t.Fatal("enable twice must succeed")
	}
}

func TestUninstallSurvivesAnUnreachableServer(t *testing.T) {
	e := setup(t)
	e.enrolled(t, uuid.MustParse("33333333-3333-4333-8333-333333333333"))
	e.api.revokeErr = client.ErrUnavailable
	code, out := e.run("uninstall")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if e.fw.deletes != 1 || e.api.revokes != 1 {
		t.Fatalf("deletes %d revokes %d", e.fw.deletes, e.api.revokes)
	}
	for _, p := range []string{deps.paths.Credential, deps.paths.State} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still present", p)
		}
	}
	if _, err := os.Stat(deps.paths.Disabled); err != nil {
		t.Fatal("disabled flag not written")
	}
}

func TestRunNeedsEnrollment(t *testing.T) {
	e := setup(t)
	if code, _ := e.run("run"); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

// A pf or WFP agent restarted in the middle of a revocation drain finds the
// state without the credential: it resumes the drain, and with nothing left
// to hold removes the state and exits with the no-restart code.
func TestRunResumesTheDrainOfARevokedHost(t *testing.T) {
	e := setup(t)
	e.fw.selfExpiring = true
	host := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	if err := os.MkdirAll(filepath.Dir(deps.paths.State), 0o700); err != nil {
		t.Fatal(err)
	}
	st := state.New(host)
	st.OrganizationID = e.newOrg
	st.Blocks[uuid.New()] = state.Block{IP: netip.MustParseAddr("203.0.113.7"), Until: time.Now().Add(-time.Minute)}
	if err := st.Save(deps.paths.State); err != nil {
		t.Fatal(err)
	}
	if code, out := e.run("run"); code != exitRevoked {
		t.Fatalf("exit %d: %s", code, out)
	}
	if _, err := os.Stat(deps.paths.State); err == nil {
		t.Fatal("state kept after the drain")
	}
}

// nftables expires its own elements: a state without a credential is not a
// drain, the agent asks for an enrollment and leaves the state alone.
func TestRunWithoutCredentialOnNftablesNeedsEnrollment(t *testing.T) {
	e := setup(t)
	if err := os.MkdirAll(filepath.Dir(deps.paths.State), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := state.New(e.newHost).Save(deps.paths.State); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.run("run"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(deps.paths.State); err != nil {
		t.Fatal("state removed without a drain")
	}
}

func TestUnknownSubcommandExits2(t *testing.T) {
	e := setup(t)
	for _, args := range [][]string{{}, {"exec"}, {"shell", "ls"}, {"version", "extra"}} {
		if code, _ := e.run(args...); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code, out := e.run("version"); code != 0 || !strings.HasPrefix(out, "callisto-sec ") {
		t.Fatalf("version: %d %q", code, out)
	}
}

func TestCredentialFileShape(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credential")
	if err := os.WriteFile(path, []byte(`{"host_id":"x","credential":"pk_1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredential(path); err == nil {
		t.Fatal("malformed credential file accepted")
	}
	// A credential without its organization is not an enrollment.
	noOrg := `{"host_id":"33333333-3333-4333-8333-333333333333","credential":"` + testCred + `"}`
	if err := os.WriteFile(path, []byte(noOrg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredential(path); err == nil {
		t.Fatal("credential without organization_id accepted")
	}
	var c credentialFile
	if err := json.Unmarshal([]byte(`{"host_id":"33333333-3333-4333-8333-333333333333","credential":"`+testCred+`"}`), &c); err != nil {
		t.Fatal(err)
	}
}
