#!/bin/sh
# callisto-sec installer: the Callisto remote IP blocking agent, for Linux
# (systemd, nftables) and macOS 12+ (launchd, pf). Windows: install.ps1.
#
#   sudo sh install.sh --enroll CSE-XXXXXXXXXXXXXXXXXXXXXXXXXX
#   sudo CALLISTO_SEC_ENROLL=CSE-... sh install.sh      (code kept out of the shell history)
#   sudo sh install.sh --require-signature --enroll ... (refuse to install without cosign)
#   sudo sh install.sh --uninstall
#
# The release workflow writes VERSION and the SHA-256 of every archive below.
# The script installs exactly that version, after checking its SHA-256 (and
# the cosign signature of checksums.txt when cosign is present). If a check
# fails, nothing is installed.
set -eu

VERSION="__VERSION__"
SHA256_AMD64="__SHA256_AMD64__"
SHA256_ARM64="__SHA256_ARM64__"
SHA256_DARWIN_AMD64="__SHA256_DARWIN_AMD64__"
SHA256_DARWIN_ARM64="__SHA256_DARWIN_ARM64__"

REPO="papacandco/callisto-sec"
BIN=/usr/local/bin/callisto-sec
ETC=/etc/callisto-sec
SERVICE_USER=callisto-sec

# Linux
UNIT=/etc/systemd/system/callisto-sec.service
LIB=/var/lib/callisto-sec

# macOS
PLIST=/Library/LaunchDaemons/com.callisto.sec.plist
LABEL=com.callisto.sec
ANCHOR=/etc/pf.anchors/com.callisto.sec
PFCONF=/etc/pf.conf
NEWSYSLOG=/etc/newsyslog.d/callisto-sec.conf
DB=/var/db/callisto-sec
PF_BEGIN="# callisto-sec begin (do not edit: install.sh --uninstall removes this block)"
PF_END="# callisto-sec end"

die() {
	printf 'callisto-sec install: %s\n' "$*" >&2
	exit 1
}

say() {
	printf '%s\n' "$*"
}

usage() {
	say "usage: sudo sh install.sh [--enroll CODE] [--require-signature]"
	say "       sudo sh install.sh --uninstall"
	say "The enrollment code can also come from CALLISTO_SEC_ENROLL."
}

ENROLL_CODE="${CALLISTO_SEC_ENROLL:-}"
REQUIRE_SIGNATURE=0
UNINSTALL=0
while [ $# -gt 0 ]; do
	case "$1" in
	--enroll)
		[ $# -ge 2 ] || die "--enroll needs a code"
		ENROLL_CODE="$2"
		shift 2
		;;
	--enroll=*)
		ENROLL_CODE="${1#--enroll=}"
		shift
		;;
	--require-signature)
		REQUIRE_SIGNATURE=1
		shift
		;;
	--uninstall)
		UNINSTALL=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage >&2
		exit 2
		;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo sh install.sh ...)"

case "$(uname -s)" in
Linux)
	OS=linux
	STATE_DIR="$LIB"
	if [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null 2>&1; then
		die "systemd is required"
	fi
	;;
Darwin)
	OS=darwin
	STATE_DIR="$DB"
	MAJOR=$(sw_vers -productVersion | cut -d. -f1)
	[ "$MAJOR" -ge 12 ] 2>/dev/null || die "macOS 12 or later is required"
	;;
*) die "unsupported system $(uname -s): Linux and macOS (Windows: install.ps1)" ;;
esac

# remove_pf_block deletes the block install.sh added to /etc/pf.conf.
remove_pf_block() {
	if grep -qxF "$PF_BEGIN" "$PFCONF" 2>/dev/null; then
		sed -i '' "/^# callisto-sec begin/,/^# callisto-sec end\$/d" "$PFCONF"
		pfctl -q -f "$PFCONF" 2>/dev/null || say "pfctl could not reload $PFCONF; check it with 'sudo pfctl -nf $PFCONF'"
	fi
}

if [ "$UNINSTALL" -eq 1 ]; then
	if [ -x "$BIN" ]; then
		# Empties the agent's rules, tries the revocation (10 s at most),
		# deletes the credential and the state.
		"$BIN" uninstall || say "callisto-sec uninstall reported an error; going on with the removal"
	fi
	if [ "$OS" = linux ]; then
		systemctl disable --now callisto-sec >/dev/null 2>&1 || true
		rm -f "$BIN" "$UNIT"
		rm -rf "$ETC" "$LIB"
		systemctl daemon-reload
		say "callisto-sec uninstalled (the $SERVICE_USER system user is kept)"
	else
		launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
		rm -f "$BIN" "$PLIST" "$NEWSYSLOG"
		remove_pf_block
		rm -f "$ANCHOR"
		rm -rf "$ETC" "$DB"
		say "callisto-sec uninstalled"
	fi
	exit 0
fi

case "$VERSION$SHA256_AMD64$SHA256_ARM64$SHA256_DARWIN_AMD64$SHA256_DARWIN_ARM64" in
*__*) die "this install.sh was not produced by a release: download it from https://github.com/$REPO/releases" ;;
esac

case "$OS/$(uname -m)" in
linux/x86_64 | linux/amd64)
	ARCH=amd64
	EXPECTED="$SHA256_AMD64"
	;;
linux/aarch64 | linux/arm64)
	ARCH=arm64
	EXPECTED="$SHA256_ARM64"
	;;
darwin/x86_64)
	ARCH=amd64
	EXPECTED="$SHA256_DARWIN_AMD64"
	;;
darwin/arm64)
	ARCH=arm64
	EXPECTED="$SHA256_DARWIN_ARM64"
	;;
*) die "unsupported architecture $(uname -m) (amd64 and arm64 only)" ;;
esac

if [ -z "$ENROLL_CODE" ] && [ ! -f "$STATE_DIR/credential" ]; then
	die "no enrollment code: use --enroll CODE or CALLISTO_SEC_ENROLL (Callisto shows the command)"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

BASE="https://github.com/$REPO/releases/download/v$VERSION"
ARCHIVE="callisto-sec_${VERSION}_${OS}_${ARCH}.tar.gz"

fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q --https-only -O "$2" "$1"
	else
		die "curl or wget is required"
	fi
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		die "sha256sum is required"
	fi
}

say "downloading callisto-sec $VERSION ($OS $ARCH)"
fetch "$BASE/$ARCHIVE" "$TMP/$ARCHIVE" || die "download failed"
GOT=$(sha256_of "$TMP/$ARCHIVE")
[ "$GOT" = "$EXPECTED" ] || die "SHA-256 mismatch for $ARCHIVE (expected $EXPECTED, got $GOT): nothing installed"
say "SHA-256 verified"

if command -v cosign >/dev/null 2>&1; then
	for f in checksums.txt checksums.txt.sig checksums.txt.pem; do
		fetch "$BASE/$f" "$TMP/$f" || die "download of $f failed: nothing installed"
	done
	cosign verify-blob \
		--certificate "$TMP/checksums.txt.pem" \
		--signature "$TMP/checksums.txt.sig" \
		--certificate-identity-regexp '^https://github.com/papacandco/callisto-sec/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com \
		"$TMP/checksums.txt" >/dev/null 2>&1 || die "cosign signature of checksums.txt does not verify: nothing installed"
	grep -qxF "$EXPECTED  $ARCHIVE" "$TMP/checksums.txt" || die "$ARCHIVE is not listed in the signed checksums.txt: nothing installed"
	say "cosign signature verified"
elif [ "$REQUIRE_SIGNATURE" -eq 1 ]; then
	die "--require-signature: cosign is not installed: nothing installed"
else
	say "cosign not found: signature not checked (the pinned SHA-256 was)"
fi

write_config() {
	if [ ! -f "$ETC/config.toml" ]; then
		umask 022
		cat >"$ETC/config.toml" <<'EOF'
# callisto-sec settings (no secret here)
# Callisto endpoint (https only)
endpoint = "https://logs.callistosignal.com"
# Blocks in place at the same time (5000 at most)
max_active = 500
# New orders accepted per minute (60 at most)
max_per_minute = 60
EOF
		chown 0:0 "$ETC/config.toml"
		chmod 0644 "$ETC/config.toml"
	fi
}

enroll() {
	if [ -n "$ENROLL_CODE" ]; then
		# Passed through the environment, never on a command line or in a log.
		CALLISTO_SEC_ENROLL="$ENROLL_CODE" "$BIN" enroll || die "enrollment failed"
	fi
	ENROLL_CODE=""
}

install_linux() {
	tar -xzf "$TMP/$ARCHIVE" -C "$TMP" callisto-sec deploy/callisto-sec.service || die "archive unreadable: nothing installed"

	if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
		NOLOGIN=/usr/sbin/nologin
		[ -x "$NOLOGIN" ] || NOLOGIN=/sbin/nologin
		useradd --system --no-create-home --home-dir /nonexistent --shell "$NOLOGIN" "$SERVICE_USER" ||
			die "cannot create the $SERVICE_USER system user"
	fi

	# An agent still running with an old identity must not see a new one appear.
	systemctl stop callisto-sec >/dev/null 2>&1 || true

	install -m 0755 -o root -g root "$TMP/callisto-sec" "$BIN"
	install -m 0644 -o root -g root "$TMP/deploy/callisto-sec.service" "$UNIT"
	install -d -m 0755 -o root -g root "$ETC"
	write_config
	# Never chown or chmod through a link: install -d would follow one.
	if [ -L "$LIB" ]; then
		die "$LIB is a symbolic link: nothing changed"
	fi
	install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$LIB"

	modprobe nf_tables 2>/dev/null || say "modprobe nf_tables failed: assuming nf_tables is built into the kernel"

	enroll

	systemctl daemon-reload
	systemctl enable callisto-sec >/dev/null
	systemctl restart callisto-sec
}

install_darwin() {
	tar -xzf "$TMP/$ARCHIVE" -C "$TMP" callisto-sec deploy/com.callisto.sec.plist deploy/com.callisto.sec.pf ||
		die "archive unreadable: nothing installed"

	# An agent still running with an old identity must not see a new one appear.
	launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true

	install -d -m 0755 -o 0 -g 0 /usr/local/bin
	install -m 0755 -o 0 -g 0 "$TMP/callisto-sec" "$BIN"
	install -d -m 0755 -o 0 -g 0 "$ETC"
	write_config
	for d in "$DB" /etc/pf.anchors; do
		[ ! -L "$d" ] || die "$d is a symbolic link: nothing changed"
	done
	install -d -m 0700 -o 0 -g 0 "$DB"

	# The rules live in the anchor file; the agent only fills its tables.
	install -d -m 0755 -o 0 -g 0 /etc/pf.anchors
	install -m 0644 -o 0 -g 0 "$TMP/deploy/com.callisto.sec.pf" "$ANCHOR"
	if ! grep -qxF "$PF_BEGIN" "$PFCONF" 2>/dev/null; then
		cp -p "$PFCONF" "$TMP/pf.conf.before" 2>/dev/null || : >"$TMP/pf.conf.before"
		{
			printf '%s\n' "$PF_BEGIN"
			printf 'anchor "%s"\n' "$LABEL"
			printf 'load anchor "%s" from "%s"\n' "$LABEL" "$ANCHOR"
			printf '%s\n' "$PF_END"
		} >>"$PFCONF"
		if ! pfctl -q -n -f "$PFCONF" 2>"$TMP/pfctl.err"; then
			cp -p "$TMP/pf.conf.before" "$PFCONF"
			cat "$TMP/pfctl.err" >&2
			die "$PFCONF refuses the callisto-sec anchor: restored, nothing changed"
		fi
	fi
	pfctl -q -f "$PFCONF" 2>/dev/null || die "pfctl could not load $PFCONF"

	cat >"$NEWSYSLOG" <<'EOF'
# callisto-sec agent log: 5 files of 1 MB, compressed
/var/log/callisto-sec.log	root:wheel	640	5	1024	*	J
EOF
	chmod 0644 "$NEWSYSLOG"

	enroll

	install -m 0644 -o 0 -g 0 "$TMP/deploy/com.callisto.sec.plist" "$PLIST"
	launchctl enable "system/$LABEL" >/dev/null 2>&1 || true
	launchctl bootstrap system "$PLIST" || die "launchctl could not start $LABEL"
}

if [ "$OS" = linux ]; then
	install_linux
else
	install_darwin
fi
say "callisto-sec $VERSION installed and running ('sudo callisto-sec status')"
