#!/bin/sh
# argza installer, served at https://argza.com/install
#
#   curl -fsSL https://argza.com/install | sh
#
# Read it before you run it: curl -fsSL https://argza.com/install | less
#
# What it does, and nothing else:
#   apt (Ubuntu, Debian):            adds argza's signed apt repository, installs the package
#   dnf/yum (RHEL, Rocky, Alma, Fedora, Amazon Linux):
#                                    adds argza's signed rpm repository, installs the package
#   anything else (Alpine, ...):     downloads the static binary from GitHub releases into
#                                    /usr/local/bin and checks its SHA-256 against the release's checksums
# It asks no questions and turns nothing on: no service is enabled or started. Next step: sudo argza
#
# Settings (environment): ARGZA_BASE_URL (default https://argza.com: repositories and key),
# ARGZA_RELEASES_URL (default https://github.com/mendelsabb/argza/releases/latest/download).
#
# The whole script is one function, called on the last line: if the download is cut off half-way,
# nothing runs.

# The SHA-256 of argza's repository signing key, written into each released copy of this script by
# scripts/pin-key.sh. The key is downloaded from the same server as the packages, so this pin is what stops
# whoever controls that server from swapping in their own key. Empty means not a released copy: refuse.
KEY_SHA256_PINNED=

main() {
	set -eu
	BASE=${ARGZA_BASE_URL:-https://argza.com}
	BASE=${BASE%/}
	RELEASES=${ARGZA_RELEASES_URL:-https://github.com/mendelsabb/argza/releases/latest/download}
	RELEASES=${RELEASES%/}

	[ "$(uname -s)" = Linux ] || die "argza runs on Linux (this is $(uname -s))."
	case "$(uname -m)" in
		x86_64 | amd64) ARCH=amd64 ;;
		aarch64 | arm64) ARCH=arm64 ;;
		*) die "no argza build for $(uname -m) yet (amd64 and arm64 only)." ;;
	esac

	if [ "$(id -u)" -eq 0 ]; then
		SUDO=
	elif command -v sudo >/dev/null 2>&1; then
		SUDO=sudo
		say "Installing needs root: you may be asked for your sudo password."
	elif command -v doas >/dev/null 2>&1; then
		SUDO=doas
	else
		die "run this as root (no sudo or doas found)."
	fi

	TMP=$(mktemp -d)
	trap 'rm -rf "$TMP"' EXIT
	trap 'exit 130' INT TERM

	if command -v apt-get >/dev/null 2>&1; then
		install_apt
	elif command -v dnf >/dev/null 2>&1; then
		install_rpm dnf
	elif command -v yum >/dev/null 2>&1; then
		install_rpm yum
	else
		install_binary
	fi

	if ! v=$(argza version 2>/dev/null); then
		die "installed, but 'argza version' failed. Please report it: https://github.com/mendelsabb/argza/issues"
	fi
	say ""
	if [ -d /run/systemd/system ] && systemctl is-active --quiet argza 2>/dev/null; then
		say "$v is installed, and the service is watching (it was already turned on)."
	else
		say "$v is installed. Nothing is running yet."
	fi
	if [ ! -d /run/systemd/system ]; then
		say "No systemd here: scan, explain and fix work; 24/7 watching needs a systemd machine."
	fi
	say ""
	say "Next step:  sudo argza"
}

say() { printf '%s\n' "$*"; }
die() {
	printf 'argza install: %s\n' "$*" >&2
	exit 1
}

# fetch URL FILE: download over HTTPS only (unless an http:// override is set for testing), fail on errors
fetch() {
	case "$1" in https://*) proto=https ;; *) proto=any ;; esac
	if command -v curl >/dev/null 2>&1; then
		if [ "$proto" = https ]; then
			curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"
		else
			curl -fsSL --retry 3 -o "$2" "$1"
		fi
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		die "need curl or wget to download."
	fi || die "could not download $1"
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		die "need sha256sum to check the download."
	fi
}

# the repository signing key: apt and dnf check every package list (and dnf every package) against it
fetch_key() {
	[ -n "$KEY_SHA256_PINNED" ] ||
		die "this copy of the installer has no pinned signing key (it is not a released copy); refusing to trust a key from $BASE."
	fetch "$BASE/argza.asc" "$TMP/argza.asc"
	grep -q '^-----BEGIN PGP PUBLIC KEY BLOCK-----' "$TMP/argza.asc" ||
		die "$BASE/argza.asc is not a PGP public key."
	got=$(sha256 "$TMP/argza.asc")
	[ "$got" = "$KEY_SHA256_PINNED" ] ||
		die "the signing key at $BASE/argza.asc does not match the key pinned in this installer: refusing (expected $KEY_SHA256_PINNED, got $got)."
}

install_apt() {
	say "Adding argza's signed apt repository ($BASE/apt)"
	fetch_key
	if [ "${BASE#https://}" != "$BASE" ] && [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
		$SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -qq -o DPkg::Lock::Timeout=300
		$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=300 ca-certificates >/dev/null
	fi
	$SUDO install -d -m 0755 /etc/apt/keyrings
	$SUDO install -m 0644 "$TMP/argza.asc" /etc/apt/keyrings/argza.asc
	cat >"$TMP/argza.sources" <<EOF
# argza: https://argza.com (packages signed with /etc/apt/keyrings/argza.asc)
Types: deb
URIs: $BASE/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/argza.asc
EOF
	$SUDO install -m 0644 "$TMP/argza.sources" /etc/apt/sources.list.d/argza.sources
	# refresh only argza's list: fast, and a broken third-party repo elsewhere can't stop the install
	$SUDO apt-get update -qq -o DPkg::Lock::Timeout=300 -o Dir::Etc::sourcelist=sources.list.d/argza.sources \
		-o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
	# dpkg's progress lines and needrestart's report are noise here: keep them in a log, show it only on failure
	if $SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y -qq -o Dpkg::Use-Pty=0 \
		-o DPkg::Lock::Timeout=300 argza >"$TMP/apt.log" 2>&1; then
		grep -v -E '^(Selecting previously|Preparing to unpack|Unpacking |Setting up |\(Reading database|Processing triggers|Scanning |Running kernel|No (services|containers|user sessions|VM guests)|packages have been installed but needrestart|argza is installed\. Next)' \
			"$TMP/apt.log" | grep -v '^[[:space:]]*$' || true
	else
		cat "$TMP/apt.log" >&2
		die "apt-get could not install argza (the output above says why)."
	fi
}

install_rpm() {
	say "Adding argza's signed rpm repository ($BASE/rpm)"
	fetch_key # fail early with a clear message; dnf/yum fetch and check the key themselves
	cat >"$TMP/argza.repo" <<EOF
# argza: https://argza.com (metadata and packages signed; key: $BASE/argza.asc)
[argza]
name=argza
baseurl=$BASE/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
metadata_expire=6h
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-argza
EOF
	$SUDO install -D -m 0644 "$TMP/argza.asc" /etc/pki/rpm-gpg/RPM-GPG-KEY-argza # the pinned, checked key
	$SUDO install -m 0644 "$TMP/argza.repo" /etc/yum.repos.d/argza.repo
	# fail loudly if argza's repo can't be read or verified (Fedora's default is to skip broken repos
	# silently); only for this command, so a argza.com outage never blocks your other dnf runs
	$SUDO "$1" -y -q --setopt=argza.skip_if_unavailable=False install argza
}

install_binary() {
	say "No apt, dnf or yum here: installing the binary from GitHub releases"
	name="argza-linux-$ARCH"
	fetch "$RELEASES/$name" "$TMP/$name"
	fetch "$RELEASES/checksums.txt" "$TMP/checksums.txt"
	want=$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1; exit }' "$TMP/checksums.txt")
	[ -n "$want" ] || die "checksums.txt has no entry for $name."
	got=$(sha256 "$TMP/$name")
	[ "$got" = "$want" ] || die "SHA-256 mismatch for $name (got $got, expected $want). Nothing was installed."
	$SUDO install -d -m 0755 /usr/local/bin
	$SUDO install -m 0755 "$TMP/$name" /usr/local/bin/argza
	say "SHA-256 matches the release's checksums.txt."
	say "That proves the download is intact, not who built it (both files come from the same place)."
	say "To check the signature too (needs cosign), see https://github.com/mendelsabb/argza/blob/main/SECURITY.md:"
	say "  cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \\"
	say "    --certificate-identity-regexp '^https://github.com/mendelsabb/argza/\\.github/workflows/release\\.yml@refs/tags/v' \\"
	say "    --certificate-oidc-issuer https://token.actions.githubusercontent.com"
}

main "$@"
