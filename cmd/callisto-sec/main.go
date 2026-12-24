// Command callisto-sec is the Callisto remote IP blocking agent. It can block
// or unblock one IP address for a bounded time, on a command signed by
// Callisto, and nothing else.
//
//	callisto-sec run        the agent (systemd unit as user callisto-sec, LaunchDaemon, Windows service)
//	callisto-sec enroll     enroll this server with a one-time code (root / administrator)
//	callisto-sec status     enrollment, emergency stop, active blocks, table
//	callisto-sec disable    emergency stop: remove the table, refuse everything (root)
//	callisto-sec enable     undo disable (root)
//	callisto-sec uninstall  remove the table, the credential and the state (root)
//	callisto-sec version
//
// The table is nftables' table inet callisto_sec on Linux, the pf anchor
// com.callisto.sec on macOS and the WFP sublayer callisto-sec on Windows.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/google/uuid"

	"github.com/papacandco/callisto-sec/internal/agent"
	"github.com/papacandco/callisto-sec/internal/client"
	"github.com/papacandco/callisto-sec/internal/config"
	"github.com/papacandco/callisto-sec/internal/denylist"
	"github.com/papacandco/callisto-sec/internal/nft"
	"github.com/papacandco/callisto-sec/internal/state"
)

// version is set at build time with -ldflags "-X main.version=<v>".
var version = "dev"

// ServiceUser owns the credential and the state.
const ServiceUser = "callisto-sec"

// exitRevoked stops the service manager from restarting a revoked agent:
// 78 for systemd (RestartPreventExitStatus=78) and Windows (the service
// handler reports it as a clean stop), 0 for launchd (KeepAlive restarts
// any non-zero exit).
const exitRevoked = platformExitRevoked

type paths struct {
	Config, Disabled, Credential, State string
}

// deps holds everything the subcommands touch outside the process, so the
// tests can replace it.
var deps = struct {
	paths       paths
	geteuid     func() int
	getenv      func(string) string
	hostname    func() (string, error)
	newFirewall func() (nft.Firewall, error)
	newAPI      func(endpoint, credential, version string) (client.API, error)
	enroll      func(ctx context.Context, endpoint, code, hostName, version string) (client.Enrollment, error)
	lookupIDs   func(name string) (uid, gid int, err error)
}{
	paths:       platformPaths(),
	geteuid:     platformGeteuid,
	getenv:      os.Getenv,
	hostname:    os.Hostname,
	newFirewall: platformFirewall,
	newAPI: func(endpoint, credential, version string) (client.API, error) {
		c, err := client.New(endpoint, credential, version)
		if err != nil {
			return nil, err
		}
		return c, nil
	},
	enroll:    client.Enroll,
	lookupIDs: platformLookupIDs,
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage: callisto-sec <command>

  run        run the agent (systemd, launchd or Windows service)
  enroll     enroll this server: --code CSE-… or CALLISTO_SEC_ENROLL (root)
  status     show enrollment, emergency stop, active blocks and table
  disable    emergency stop: remove the table and refuse every order (root)
  enable     undo disable (root)
  uninstall  remove the table, revoke, delete the credential and the state (root)
  version    print the version
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "version":
		if len(rest) != 0 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		fmt.Fprintf(stdout, "callisto-sec %s\n", version)
		return 0
	case "run":
		return cmdRun(stderr)
	case "enroll":
		return cmdEnroll(rest, stdout, stderr)
	case "status":
		return cmdStatus(stdout, stderr)
	case "disable":
		return cmdDisable(stdout, stderr)
	case "enable":
		return cmdEnable(stdout, stderr)
	case "uninstall":
		return cmdUninstall(stdout, stderr)
	}
	fmt.Fprint(stderr, usage)
	return 2
}

func requireRoot(sub string, stderr io.Writer) bool {
	if deps.geteuid() != 0 {
		fmt.Fprintf(stderr, "callisto-sec %s must be run as root\n", sub)
		return false
	}
	return true
}

// credentialFile is /var/lib/callisto-sec/credential: the host identity
// and its secret. It is never printed. OrganizationID is the organization
// secd returned at enrollment, pinned from then on; it is mandatory.
type credentialFile struct {
	HostID         uuid.UUID `json:"host_id"`
	OrganizationID uuid.UUID `json:"organization_id"`
	Credential     string    `json:"credential"`
}

var credentialPattern = regexp.MustCompile(`^csh_[0-9a-f]{64}$`)

func readCredential(path string) (credentialFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return credentialFile{}, err
	}
	var c credentialFile
	if err := json.Unmarshal(raw, &c); err != nil || c.HostID == uuid.Nil || c.OrganizationID == uuid.Nil || !credentialPattern.MatchString(c.Credential) {
		return credentialFile{}, errors.New("malformed credential file")
	}
	return c, nil
}

// writeCredential writes the credential atomically. Run as root for the
// service user (uid >= 0), the temporary file is given away through its
// descriptor before the rename: never chown by path in a directory the
// service user can write to, where a planted symlink would redirect it. The
// rename replaces a planted symlink rather than following it.
func writeCredential(path string, c credentialFile, uid, gid int) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".credential-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if uid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			return err
		}
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func cmdRun(stderr io.Writer) int {
	logger := slog.New(slog.NewJSONHandler(logOutput(stderr), nil)).With("version", version)
	cfg, err := config.Load(deps.paths.Config)
	if err != nil {
		logger.Error("configuration refused", "error", err.Error())
		return 1
	}
	cred, credErr := readCredential(deps.paths.Credential)
	fw, err := deps.newFirewall()
	if err != nil {
		logger.Error("firewall unavailable", "firewall", firewallName, "error", err.Error())
		return 1
	}
	a := &agent.Agent{
		FW:             fw,
		StatePath:      deps.paths.State,
		CredentialPath: deps.paths.Credential,
		DisabledPath:   deps.paths.Disabled,
		Cfg:            cfg,
		Logger:         logger,
		Sources:        denylist.DefaultSources(),
	}
	if credErr != nil {
		// pf and WFP keep a revoked host's blocks until their signed end: a
		// restart in the middle of that drain finds the state without the
		// credential and resumes it.
		if errors.Is(credErr, fs.ErrNotExist) && !fw.KernelExpiry() && fileExists(deps.paths.State) {
			logger.Info("revoked host: holding the remaining blocks until their signed end")
			return runService(func(ctx context.Context) int { return exitCode(logger, a.Drain(ctx)) })
		}
		logger.Error("not enrolled: run `callisto-sec enroll` first", "error_class", "credential")
		return 1
	}
	api, err := deps.newAPI(cfg.Endpoint, cred.Credential, version)
	if err != nil {
		logger.Error("gateway client refused", "error_class", "client")
		return 1
	}
	a.API, a.HostID, a.OrganizationID = api, cred.HostID, cred.OrganizationID
	logger.Info("agent started", "host_id", cred.HostID.String(), "firewall", firewallName)
	return runService(func(ctx context.Context) int { return exitCode(logger, a.Run(ctx)) })
}

func exitCode(logger *slog.Logger, err error) int {
	switch {
	case errors.Is(err, agent.ErrExitRevoked):
		return exitRevoked
	case err != nil:
		logger.Error("agent stopped", "error", err.Error())
		return 1
	}
	return 0
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func cmdEnroll(args []string, stdout, stderr io.Writer) int {
	if !requireRoot("enroll", stderr) {
		return 1
	}
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // never echo arguments: one of them is the code
	code := flags.String("code", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: callisto-sec enroll [--code CSE-…]   (or CALLISTO_SEC_ENROLL in the environment)")
		return 2
	}
	if *code == "" {
		*code = deps.getenv("CALLISTO_SEC_ENROLL")
	}
	if *code == "" {
		fmt.Fprintln(stderr, "callisto-sec enroll: no enrollment code (--code or CALLISTO_SEC_ENROLL)")
		return 2
	}
	cfg, err := config.Load(deps.paths.Config)
	if err != nil {
		fmt.Fprintf(stderr, "callisto-sec enroll: %v\n", err)
		return 1
	}
	hostName, err := deps.hostname()
	if err != nil || hostName == "" {
		fmt.Fprintln(stderr, "callisto-sec enroll: cannot read the host name")
		return 1
	}
	uid, gid, err := deps.lookupIDs(ServiceUser)
	if err != nil {
		fmt.Fprintf(stderr, "callisto-sec enroll: system user %s missing (install.sh creates it)\n", ServiceUser)
		return 1
	}
	// The state directory is writable by the service user: it is checked
	// before anything is written into it, and nothing in it is ever changed
	// by path (see ownDir, writeCredential, state.SaveOwned).
	if err := ownDir(filepath.Dir(deps.paths.Credential), uid, gid); err != nil {
		fmt.Fprintf(stderr, "callisto-sec enroll: refusing the state directory: %v\n", err)
		return 1
	}
	if filepath.Dir(deps.paths.State) != filepath.Dir(deps.paths.Credential) {
		if err := ownDir(filepath.Dir(deps.paths.State), uid, gid); err != nil {
			fmt.Fprintf(stderr, "callisto-sec enroll: refusing the state directory: %v\n", err)
			return 1
		}
	}

	// Callisto checks the code first: a refused, used or expired code (an old
	// install line run again) leaves the current enrollment and its blocks
	// exactly as they were.
	ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()
	enr, err := deps.enroll(ctx, cfg.Endpoint, *code, hostName, version)
	switch {
	case errors.Is(err, client.ErrInvalidCode):
		fmt.Fprintln(stderr, "callisto-sec enroll: invalid, used or expired enrollment code; generate a new one in Callisto")
		return 1
	case err != nil:
		fmt.Fprintf(stderr, "callisto-sec enroll: enrollment failed: %v\n", err)
		return 1
	case enr.OrganizationID == uuid.Nil:
		fmt.Fprintf(stderr, "callisto-sec enroll: enrollment failed: %v\n", client.ErrNoOrganization)
		return 1
	}

	// Only once the new identity is granted does a machine already enrolled
	// start from scratch: the blocks of the old identity go (the server
	// revoked the old host when it granted this one).
	if _, err := os.Stat(deps.paths.Credential); err == nil {
		fw, err := deps.newFirewall()
		if err == nil {
			err = fw.Delete()
		}
		if err != nil {
			fmt.Fprintf(stderr, "callisto-sec enroll: cannot remove the previous table: %v (the code is now used: generate a new one in Callisto)\n", err)
			return 1
		}
		if err := removeIfPresent(deps.paths.State); err != nil {
			fmt.Fprintln(stderr, "callisto-sec enroll: cannot remove the previous state (the code is now used: generate a new one in Callisto)")
			return 1
		}
		fmt.Fprintln(stdout, "previous enrollment found: its table and state were removed")
	}

	cred := credentialFile{HostID: enr.HostID, OrganizationID: enr.OrganizationID, Credential: enr.Credential}
	if err := writeCredential(deps.paths.Credential, cred, uid, gid); err != nil {
		fmt.Fprintln(stderr, "callisto-sec enroll: cannot write the credential")
		return 1
	}
	st := state.New(enr.HostID)
	st.OrganizationID = enr.OrganizationID
	if err := st.SaveOwned(deps.paths.State, uid, gid); err != nil {
		fmt.Fprintln(stderr, "callisto-sec enroll: cannot write the state")
		return 1
	}
	fmt.Fprintf(stdout, "enrolled: host_id %s, host name %s\n", enr.HostID, hostName)
	return 0
}

func cmdStatus(stdout, stderr io.Writer) int {
	cred, err := readCredential(deps.paths.Credential)
	switch {
	case err == nil:
		fmt.Fprintf(stdout, "enrolled: yes\nhost_id: %s\norganization_id: %s\n", cred.HostID, cred.OrganizationID)
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintln(stdout, "enrolled: no")
	case errors.Is(err, fs.ErrPermission):
		fmt.Fprintln(stdout, "enrolled: unknown (credential unreadable, run as root)")
	default:
		fmt.Fprintln(stdout, "enrolled: no (credential file malformed)")
	}
	disabled := "no"
	if _, err := os.Stat(deps.paths.Disabled); err == nil {
		disabled = "yes"
	}
	fmt.Fprintf(stdout, "disabled: %s\n", disabled)
	st, err := state.Load(deps.paths.State)
	if err != nil {
		fmt.Fprintln(stdout, "active blocks: unknown (state unreadable)")
	} else {
		now := time.Now()
		n := 0
		for _, b := range st.Blocks {
			if b.Until.After(now) {
				n++
			}
		}
		fmt.Fprintf(stdout, "active blocks: %d\n", n)
	}
	table := "unknown"
	if fw, err := deps.newFirewall(); err == nil {
		if ok, err := fw.Exists(); err == nil {
			table = "absent"
			if ok {
				table = "present"
			}
		}
	}
	fmt.Fprintf(stdout, "table: %s (%s)\n", table, firewallName)
	return 0
}

func cmdDisable(stdout, stderr io.Writer) int {
	if !requireRoot("disable", stderr) {
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(deps.paths.Disabled), 0o755); err != nil {
		fmt.Fprintln(stderr, "callisto-sec disable: cannot create the configuration directory")
		return 1
	}
	if err := os.WriteFile(deps.paths.Disabled, []byte("disabled locally\n"), 0o644); err != nil {
		fmt.Fprintln(stderr, "callisto-sec disable: cannot write the flag")
		return 1
	}
	fw, err := deps.newFirewall()
	if err == nil {
		err = fw.Delete()
	}
	if err != nil {
		fmt.Fprintf(stderr, "callisto-sec disable: flag written, but the table could not be removed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "disabled: %s emptied, every order will be refused\n", firewallName)
	return 0
}

func cmdEnable(stdout, stderr io.Writer) int {
	if !requireRoot("enable", stderr) {
		return 1
	}
	if err := removeIfPresent(deps.paths.Disabled); err != nil {
		fmt.Fprintln(stderr, "callisto-sec enable: cannot remove the flag")
		return 1
	}
	fmt.Fprintln(stdout, "enabled: the agent rebuilds its table within 30 seconds")
	return 0
}

func cmdUninstall(stdout, stderr io.Writer) int {
	if !requireRoot("uninstall", stderr) {
		return 1
	}
	code := 0
	// Refuse every order first, in case the unit is still running.
	if err := os.MkdirAll(filepath.Dir(deps.paths.Disabled), 0o755); err == nil {
		_ = os.WriteFile(deps.paths.Disabled, []byte("uninstalled\n"), 0o644)
	}
	fw, err := deps.newFirewall()
	if err == nil {
		err = fw.Delete()
	}
	if err != nil {
		fmt.Fprintf(stderr, "callisto-sec uninstall: %s could not be removed: %v\n", firewallName, err)
		code = 1
	}
	if cred, err := readCredential(deps.paths.Credential); err == nil {
		if cfg, err := config.Load(deps.paths.Config); err == nil {
			if api, err := deps.newAPI(cfg.Endpoint, cred.Credential, version); err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				if err := api.Revoke(ctx); err != nil {
					fmt.Fprintln(stdout, "server-side revocation not confirmed; revoke the server in Callisto if it still shows")
				}
				cancel()
			}
		}
	}
	for _, p := range []string{deps.paths.Credential, deps.paths.State} {
		if err := removeIfPresent(p); err != nil {
			fmt.Fprintf(stderr, "callisto-sec uninstall: cannot remove %s\n", p)
			code = 1
		}
	}
	if _, err := os.Stat(deps.paths.Disabled); err != nil {
		fmt.Fprintln(stderr, "callisto-sec uninstall: cannot write the disabled flag")
		code = 1
	}
	if code == 0 {
		fmt.Fprintf(stdout, "uninstalled: %s, credential and state removed\n", firewallName)
	}
	return code
}
