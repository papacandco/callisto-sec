# How callisto-sec works

This page is for people who want to check exactly what the agent can do on their server. To install
it, see the [README](../README.md).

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

- is not addressed to this server (`host_id`), or to another organization than the one it enrolled
  with, has expired, or is older than its clock allows;
- targets an address it never blocks: loopback, private (RFC 1918), link-local, CGNAT `100.64.0.0/10`,
  multicast, `0.0.0.0/8`, broadcast, `::`, `fc00::/7`, `fe80::/10`, `ff00::/8`, IPv4-mapped
  `::ffff:0:0/96`, the server's own interface addresses, its default gateways, its DNS servers, the
  Callisto endpoint it talks to, and on Linux the management ranges of the Callisto firewall table
  (`table inet callisto`, sets `mgmt4`/`mgmt6`) when that table exists. Gateways and DNS servers come
  from `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf` on Linux, the routing table and
  `/etc/resolv.conf` on macOS, and the network adapters' settings on Windows;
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

### macOS (12 or later)

| Path / object | Content |
| --- | --- |
| `/usr/local/bin/callisto-sec` | the binary |
| `/Library/LaunchDaemons/com.callisto.sec.plist` | the LaunchDaemon (root: `/dev/pf` is root only), restarted 10 s after any exit but a clean one |
| `/etc/callisto-sec/config.toml` | settings (root:wheel 0644, no secret) |
| `/etc/callisto-sec/disabled` | emergency stop flag |
| `/var/db/callisto-sec/credential` | the server's identity with Callisto (0600, root) |
| `/var/db/callisto-sec/state.json` | the blocks in place and the orders already seen (0600, root) |
| `/var/log/callisto-sec.log` | the agent's log (0640, rotated by `/etc/newsyslog.d/callisto-sec.conf`) |
| `/etc/pf.anchors/com.callisto.sec` | the agent's pf rules, below |
| `/etc/pf.conf` | one block, between `# callisto-sec begin` and `# callisto-sec end`, that loads the anchor |

The anchor `com.callisto.sec`:

```text
table <callisto_sec4> persist
table <callisto_sec6> persist
block drop in quick inet from <callisto_sec4> to any
block drop in quick inet6 from <callisto_sec6> to any
```

The agent only adds and removes addresses in these two tables, through `/dev/pf`; it never loads rules
and never touches another anchor or table. The installer checks the new `/etc/pf.conf` with `pfctl -n`
and puts the old one back if pf refuses it. The agent enables pf, which macOS leaves off by default;
the stock rules pass everything, so nothing else changes.

Limits on macOS:

- pf has no per-address timeout: the agent itself removes each address when its signed duration ends
  (checked at each poll of Callisto, every 30 seconds at most), and at start empties its tables then puts back the blocks still
  running from `state.json`. While the agent is stopped, a block lasts past its end until it starts.
- pf keeps the connections it already tracks: a TCP session opened by the address before the block
  goes on until it closes; every new connection from it is dropped.
- A macOS update may restore the stock `/etc/pf.conf`, which removes the anchor: run `install.sh` again
  (the server keeps its enrollment, no new code needed).

### Windows (10, Server 2016 or later)

| Path / object | Content |
| --- | --- |
| `C:\Program Files\Callisto\callisto-sec\callisto-sec.exe` | the binary |
| service `callisto-sec` | runs as LocalSystem, automatic start, restarted after a failure (10 s, then 60 s); logs to the Application event log, source `callisto-sec` |
| `C:\ProgramData\Callisto\callisto-sec\config.toml` | settings (no secret) |
| `C:\ProgramData\Callisto\callisto-sec\disabled` | emergency stop flag |
| `C:\ProgramData\Callisto\callisto-sec\credential` | the server's identity with Callisto |
| `C:\ProgramData\Callisto\callisto-sec\state.json` | the blocks in place and the orders already seen |
| WFP provider and sublayer `callisto-sec` | its own Windows Filtering Platform objects, and only those |

`C:\ProgramData\Callisto` and its `callisto-sec` folder are owned by Administrators and only SYSTEM and
Administrators can open them (inheritance removed). The installer and the agent set this on every
start, and refuse a folder owned by another account or replaced by a link.

Each blocked address is one WFP block filter in the agent's sublayer, at the inbound IP packet layer
(IPv4 or IPv6) with the remote address as its only condition, so every packet from it is dropped,
established connections included. The objects are not persistent: they go away at reboot, and the agent
puts back the blocks still running from `state.json`. It never deletes a filter, sublayer or provider
that is not its own.

As on macOS, WFP has no timeout: the agent removes each filter when its signed duration ends, and while
the service is stopped a block lasts past its end until it starts again.

## Settings: `config.toml`

```toml
# Callisto endpoint (https only)
endpoint = "https://logs.callistosignal.com"
# Blocks in place at the same time (5000 at most)
max_active = 500
# New orders accepted per minute
max_per_minute = 60
```

## Status and emergency stop

```sh
sudo callisto-sec status    # enrollment, host_id, emergency stop, active blocks, table present
sudo callisto-sec disable   # removes the table and refuses every order, without asking Callisto
sudo callisto-sec enable    # back to normal
```

"The table" is the agent's own firewall objects: `table inet callisto_sec` on Linux, the two tables of
the pf anchor on macOS (emptied), its WFP filters on Windows. On Windows, run the commands in an
administrator PowerShell: `& "$env:ProgramFiles\Callisto\callisto-sec\callisto-sec.exe" status`.

`status` never shows the credential.

## Revocation from Callisto

When the server is revoked in Callisto, the agent deletes its credential, stops asking for orders and
does not remove the blocks already in place: that answer from the server is not signed, so it is not
allowed to lift protection.

- On Linux each block carries its own kernel timeout, set from its signed duration (30 days at most),
  and ends on its own: the agent deletes its state too and exits (systemd does not restart it).
- On macOS and Windows nothing would end the blocks without the agent, so it keeps its state, stays
  running only to remove each block at its signed end (a restart resumes this), then deletes the state
  and exits cleanly (launchd and the service manager do not restart it). Enrolling the server again
  meanwhile stops this and leaves the new enrollment alone.

To remove the blocks at once, run `callisto-sec disable` or `callisto-sec uninstall` as root or
administrator.

## What the installer does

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

`sudo sh install.sh --uninstall` runs `callisto-sec uninstall` (removes `table inet callisto_sec`, tries
to revoke the server with Callisto for at most 10 seconds without depending on it, deletes the
credential and the state), stops and disables the unit, then removes the binary, the unit,
`/etc/callisto-sec` and `/var/lib/callisto-sec`. The `callisto-sec` system user is kept.

On macOS the same `install.sh` installs the LaunchDaemon, the pf anchor, the `/etc/pf.conf` block and
the log rotation instead of the systemd unit; Callisto shows `shasum -a 256 -c -` in place of
`sha256sum`. `--uninstall` also removes the `/etc/pf.conf` block (then reloads pf), the anchor, the
log rotation file and `/var/db/callisto-sec`.

On Windows, Callisto shows four PowerShell lines: turn on TLS 1.2 (Server 2016), download `install.ps1`
of the pinned version, refuse it unless its SHA-256 is the pinned one, run it with the code
(`-Enroll CSE-…`, or `$env:CALLISTO_SEC_ENROLL`). `install.ps1` downloads the zip of its own version,
checks its SHA-256 and, when `cosign` is installed, the signature of `checksums.txt` (required with
`-RequireSignature`), protects `C:\ProgramData\Callisto`, enrolls, registers the event log source, and
creates and starts the service. `-Uninstall` runs `callisto-sec uninstall` (removes the agent's WFP
objects, tries the revocation, deletes the credential and the state), deletes the service and the
event log source, then removes both folders.

## Verify a release yourself

```sh
V=X.Y.Z
base=https://github.com/papacandco/callisto-sec/releases/download/v$V
curl -fsSLO $base/callisto-sec_${V}_linux_amd64.tar.gz
curl -fsSLO $base/checksums.txt
curl -fsSLO $base/checksums.txt.sig
curl -fsSLO $base/checksums.txt.pem

sha256sum --ignore-missing -c checksums.txt     # macOS: shasum -a 256 --ignore-missing -c checksums.txt

cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp '^https://github.com/papacandco/callisto-sec/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

Each release also carries an SBOM and a build provenance attestation
(`gh attestation verify callisto-sec_${V}_linux_amd64.tar.gz --repo papacandco/callisto-sec`).
