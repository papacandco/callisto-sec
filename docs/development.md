# Development

Go 1.26.12 (the `go` line of go.mod, which every workflow reads), no cgo.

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

The agent also builds on macOS so you can work on it there, but every firewall operation returns
"unsupported" outside Linux. It does not build on Windows.
