# callisto-sec

The Callisto agent that blocks attacking IP addresses on your Linux, macOS or Windows server.

When Callisto raises a security alert about an IP address (brute force on SSH, scans…), you can click
**Block this IP** and choose a duration. callisto-sec, installed on your server, then drops all traffic
from that address until the time is up.

It can only do two things: **block one IP address for a limited time** (60 seconds to 30 days), and
**unblock it**. It never opens a port, never runs a program, and never touches your other firewall
rules. The code is public so you can check this yourself: see [How it works](docs/how-it-works.md).

## Before you start

- A server on **amd64** or **arm64**, one of:
  - **Linux** with **systemd** (Ubuntu, Debian, RHEL, Rocky, Alma, Amazon Linux… any recent
    distribution), firewall: nftables;
  - **macOS 12** (Monterey) or later, firewall: pf;
  - **Windows 10** or **Windows Server 2016** or later, firewall: Windows Filtering Platform.
- Administrator access (`sudo` on Linux and macOS, PowerShell **Run as administrator** on Windows).
- In Callisto: a log source for this server, and **remote IP blocking** turned on in
  **Monitoring › Security › Active response**. Only an owner or an admin of the organization can turn
  it on.

## Install

1. In Callisto, open **Monitoring › Security › Active response** and click **Enroll a server**.
2. Pick your server's system (Linux, macOS, Windows) and copy the lines Callisto shows you. They look
   like this:

   Linux:

   ```sh
   curl -fsSLO https://github.com/papacandco/callisto-sec/releases/download/vX.Y.Z/install.sh
   echo "<sha256>  install.sh" | sha256sum -c - && sudo sh install.sh --enroll CSE-XXXXXXXXXXXXXXXXXXXXXXXXXX
   ```

   macOS (in Terminal):

   ```sh
   curl -fsSLO https://github.com/papacandco/callisto-sec/releases/download/vX.Y.Z/install.sh
   echo "<sha256>  install.sh" | shasum -a 256 -c - && sudo sh install.sh --enroll CSE-XXXXXXXXXXXXXXXXXXXXXXXXXX
   ```

   Windows (in PowerShell run as administrator):

   ```powershell
   [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
   Invoke-WebRequest -UseBasicParsing https://github.com/papacandco/callisto-sec/releases/download/vX.Y.Z/install.ps1 -OutFile install.ps1
   if ((Get-FileHash install.ps1 -Algorithm SHA256).Hash -ne '<sha256>') { throw 'install.ps1: SHA-256 mismatch' }
   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Enroll CSE-XXXXXXXXXXXXXXXXXXXXXXXXXX
   ```

3. Run them on your server.

That's it: the server appears in Callisto's list within a few seconds.

The `CSE-…` code links this server to your organization. It works **once**, for **15 minutes**, so a
command left in a shell history or a ticket is useless afterwards. If it has expired, generate a new
one in Callisto.

## Everyday commands

```sh
sudo callisto-sec status    # is the server enrolled? how many IPs are blocked?
sudo callisto-sec disable   # emergency stop: lifts every block and refuses new ones
sudo callisto-sec enable    # back to normal
```

`disable` works even if Callisto is unreachable. On Windows, run the same commands without `sudo` in
an administrator PowerShell: `& "$env:ProgramFiles\Callisto\callisto-sec\callisto-sec.exe" status`.

## Uninstall

```sh
sudo sh install.sh --uninstall                                          # Linux, macOS
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall       # Windows, as administrator
```

This lifts every block, removes the server from Callisto, and deletes the agent and its files.

On macOS, a system update may restore the stock `/etc/pf.conf` and drop the agent's anchor: blocks are
then no longer enforced. Run `install.sh` again (no new code needed: the server keeps its enrollment).

You can also remove the server from Callisto's list. The agent then stops on its own; the blocks
already in place end at their planned time (or run `sudo callisto-sec disable` to lift them at once).

## More

- [How it works](docs/how-it-works.md): exactly what the agent may do, the files it writes, the
  firewall table, its settings, and how to check a release yourself.
- [Development](docs/development.md): build and test.
- Security issue? See [SECURITY.md](SECURITY.md).

License: Apache-2.0, see [LICENSE](LICENSE).
