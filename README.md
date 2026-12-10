# callisto-sec

The Callisto remote IP blocking agent. You install it on your own Linux server, after turning on
**remote IP blocking** in Callisto (Monitoring › Security › Active response). It lets Callisto block
attacking IP addresses on that server when you ask for it from an alert.

The code is public so that you can check exactly what it can do on your machine.

## What it can do, and nothing else

1. **Block one IP address** (an IPv4 `/32` or an IPv6 `/128`) for a bounded time, 60 seconds to 30 days.
2. **Unblock one IP address** it blocked earlier.

That is the whole protocol. There is no way to express anything else: no range, no port opening, no
allow rule, no process, no user, no command. The agent never starts a process (a test, `TestNoProcessExecution`,
fails the build on any `os/exec` import or `syscall.Exec`, `syscall.ForkExec`, `os.StartProcess` call),
and it only ever adds `drop` rules.

Every order must carry an Ed25519 signature made by Callisto's signing service. The public keys are
compiled into the binary, and nothing the server sends can replace them. The agent also refuses an
order that:

- is not addressed to this server (`host_id`), has expired, or is older than its clock allows;
- targets an address it never blocks: loopback, private (RFC 1918), link-local, CGNAT `100.64.0.0/10`,
  multicast, `0.0.0.0/8`, broadcast, `::`, `fc00::/7`, `fe80::/10`, `ff00::/8`, IPv4-mapped
  `::ffff:0:0/96`, the server's own interface addresses, its default gateways, the `nameserver` entries
  of `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf`, the Callisto endpoint it talks to, and
  the management ranges of the Callisto firewall table (`table inet callisto`, sets `mgmt4`/`mgmt6`)
  when that table exists;
- would go past 500 active blocks (configurable, 5000 at most) or 60 new orders per minute.

## What it touches

| Path / object | Content |
| --- | --- |
| `/usr/local/bin/callisto-sec` | the binary |
| `/etc/systemd/system/callisto-sec.service` | the unit: user `callisto-sec`, only `CAP_NET_ADMIN`, strict sandbox |
| `/etc/callisto-sec/config.toml` | settings (root:root 0644, no secret) |
| `/etc/callisto-sec/disabled` | emergency stop flag, present only when you disabled the agent |
| `/var/lib/callisto-sec/credential` | the server's identity with Callisto (0600, user `callisto-sec`) |
| `/var/lib/callisto-sec/state.json` | the blocks in place with their signed orders, and the orders already seen (0600) |
| `table inet callisto_sec` | its own nftables table, and only that one |

The nftables table:

```
table inet callisto_sec {
  set block4 { type ipv4_addr; flags timeout; size 5000; }
  set block6 { type ipv6_addr; flags timeout; size 5000; }
  chain pre { type filter hook prerouting priority -300; policy accept;
              ip saddr @block4 drop
              ip6 saddr @block6 drop }
}
```

It is driven over netlink. The agent never runs `flush ruleset` and never writes to another table, so it
cannot open anything that ufw, firewalld, iptables-nft or your own rules close. The sets do not survive a
reboot: the agent puts back the blocks still running from `state.json`, after checking each signature
again.

### `config.toml`

```toml
# Callisto endpoint (https only)
endpoint = "https://logs.callistosignal.com"
# Blocks in place at the same time (5000 at most)
max_active = 500
# New orders accepted per minute
max_per_minute = 60
```

## Emergency stop

```sh
sudo callisto-sec disable   # removes the table and refuses every order, without asking Callisto
sudo callisto-sec enable    # back to normal
```

## Revocation from Callisto

When the server is revoked in Callisto, the agent deletes its credential and its state, stops asking for
orders and exits (systemd does not restart it). It does not remove the blocks already in place: that
answer from the server is not signed, so it is not allowed to lift protection. Each block carries its
own kernel timeout, set from its signed duration (30 days at most), and ends on its own. To remove them
at once, run `sudo callisto-sec disable` or `sudo callisto-sec uninstall`.

`sudo callisto-sec status` shows whether the server is enrolled, its `host_id`, whether the agent is
disabled, the number of active blocks and whether the table is present. It never shows the credential.

## Uninstall

```sh
sudo sh install.sh --uninstall
```

It runs `callisto-sec uninstall` (removes `table inet callisto_sec`, tries to revoke the server with
Callisto for at most 10 seconds without depending on it, deletes the credential and the state), stops
and disables the unit, then removes the binary, the unit, `/etc/callisto-sec` and `/var/lib/callisto-sec`.
The `callisto-sec` system user is kept.

## Install

Callisto shows the exact command, with a pinned version and the SHA-256 of `install.sh`:

```sh
curl -fsSLO https://github.com/papacandco/callisto-sec/releases/download/vX.Y.Z/install.sh
echo "<sha256>  install.sh" | sha256sum -c - && sudo sh install.sh --enroll CSE-XXXXXXXXXXXXXXXXXXXXXXXXXX
```

To keep the enrollment code out of your shell history: `sudo CALLISTO_SEC_ENROLL=CSE-… sh install.sh`.
The code is valid for 15 minutes and works once.

`install.sh` downloads the archive of its own version, checks its SHA-256 (written into the script at
release time), checks the cosign signature of `checksums.txt` when `cosign` is installed (required with
`--require-signature`), and installs nothing if a check fails.

## Verify a release yourself

```sh
V=X.Y.Z
base=https://github.com/papacandco/callisto-sec/releases/download/v$V
curl -fsSLO $base/callisto-sec_${V}_linux_amd64.tar.gz
curl -fsSLO $base/checksums.txt
curl -fsSLO $base/checksums.txt.sig
curl -fsSLO $base/checksums.txt.pem

sha256sum --ignore-missing -c checksums.txt

cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp '^https://github.com/papacandco/callisto-sec/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

Each release also carries an SBOM and a build provenance attestation
(`gh attestation verify callisto-sec_${V}_linux_amd64.tar.gz --repo papacandco/callisto-sec`).

## Build and test

Go 1.26.11 (the `go` line of go.mod, which every workflow reads), no cgo.

```sh
make build        # static binaries in dist/
make test         # unit tests, no privilege needed
make lint
make vuln
```

`make integration` creates and deletes nftables tables. Run it only in CI or under `sudo unshare -n` on
a disposable machine, never on a workstation without an isolated network namespace.

The `devkeys` build tag replaces the compiled public keys with a test key whose private half is public
(seed bytes `0x00…0x1f`, `kid` `csk-test-1`). Released binaries are never built with it, and the release
workflow checks that they do not contain that `kid`.

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md).

## License

Apache-2.0, see [LICENSE](LICENSE).
