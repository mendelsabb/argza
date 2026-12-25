#!/usr/bin/env sh
# Writes the SHA-256 of the repository signing key into a copy of install.sh, so a released installer
# only ever trusts that one key. Usage: scripts/pin-key.sh install.sh argza.asc > out/install
set -eu
[ $# -eq 2 ] || { echo "usage: $0 install.sh key.asc" >&2; exit 2; }
grep -q '^-----BEGIN PGP PUBLIC KEY BLOCK-----' "$2" || { echo "$2 is not a PGP public key" >&2; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then h=$(sha256sum "$2" | cut -d' ' -f1); else h=$(shasum -a 256 "$2" | cut -d' ' -f1); fi
grep -q '^KEY_SHA256_PINNED=$' "$1" || { echo "$1 has no empty KEY_SHA256_PINNED= line" >&2; exit 1; }
sed "s/^KEY_SHA256_PINNED=\$/KEY_SHA256_PINNED=$h/" "$1"
