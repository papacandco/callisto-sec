# Security policy

callisto-sec runs with `CAP_NET_ADMIN` on our customers' servers. We take every report seriously.

## Reporting a vulnerability

Report it **privately** through GitHub Security Advisories:
<https://github.com/papacandco/callisto-sec/security/advisories/new>.

Please do not open a public issue, pull request or discussion for a vulnerability.

Include what you can: the affected version (`callisto-sec version`), the steps to reproduce, and what an
attacker gains. We acknowledge a report within three working days and keep you informed until it is fixed.

## Scope

In scope, in particular:

- any way to make the agent do something other than block or unblock one IP address for a bounded time;
- any way to make it accept an order without a valid signature from a compiled key, for another host, or
  expired;
- any way to make it block an address of its local deny list (loopback, private ranges, the server's own
  addresses, gateways, DNS servers, the Callisto endpoint, the management ranges);
- any way to make it write outside `table inet callisto_sec`, or add anything other than a `drop`;
- leaks of the server credential;
- weaknesses in `install.sh` or in the release signing.

## Supported versions

Only the latest release receives fixes. The agent never updates itself: upgrading is a new install of a
pinned version.
