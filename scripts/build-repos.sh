#!/usr/bin/env bash
# Builds the signed apt and dnf repositories from the packages, as static files to host at
# https://argza.com/apt and https://argza.com/rpm. Runs in Docker.
#
#   scripts/build-repos.sh PKG_DIR SIGNING_KEY OUT_DIR
#
# PKG_DIR      the .deb and .rpm files (scripts/build-packages.sh)
# SIGNING_KEY  the ASCII-armored *private* OpenPGP key (RSA 4096, see docs/RELEASING.md). It is mounted
#              read-only into throwaway containers and never copied into OUT_DIR.
# OUT_DIR      gets: argza.asc (public key), apt/ (dists/stable signed with InRelease + Release.gpg,
#              pool/), rpm/ (signed .rpm files, repodata/ with a signed repomd.xml), and example client
#              files argza.sources (apt, deb822) and argza.repo (dnf/yum).
# Env: GPG_PASSPHRASE_FILE (if the key has a passphrase), BASE_URL (default https://argza.com, used in the
# example files only).
#
# Every package list is signed; apt checks Release against the key, dnf checks repomd.xml and each rpm.
# The repositories hold only the packages in PKG_DIR (no history).
set -euo pipefail
PKG=${1:?usage: scripts/build-repos.sh PKG_DIR SIGNING_KEY OUT_DIR}
KEY=${2:?usage: scripts/build-repos.sh PKG_DIR SIGNING_KEY OUT_DIR}
OUT=${3:?usage: scripts/build-repos.sh PKG_DIR SIGNING_KEY OUT_DIR}
BASE_URL=${BASE_URL:-https://argza.com}
DEBIAN_IMAGE=debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
FEDORA_IMAGE=fedora:41@sha256:f1a3fab47bcb3c3ddf3135d5ee7ba8b7b25f2e809a47440936212a3a50957f3d

abs() { (cd "$(dirname "$1")" && echo "$PWD/$(basename "$1")"); }
PKG=$(abs "$PKG"); KEY=$(abs "$KEY"); mkdir -p "$OUT"; OUT=$(abs "$OUT")
ls "$PKG"/*.deb "$PKG"/*.rpm >/dev/null
if [ -n "${GPG_PASSPHRASE_FILE:-}" ]; then
  PASS=$(abs "$GPG_PASSPHRASE_FILE")
else
  PASS=$(mktemp); trap 'rm -f "$PASS"' EXIT   # empty passphrase (unprotected key)
fi
rm -rf "$OUT/apt" "$OUT/rpm"

# shared by both containers: import the key into a throwaway keyring, sign non-interactively
GPG_SETUP='
set -eu
export GNUPGHOME=$(mktemp -d)
echo allow-loopback-pinentry > $GNUPGHOME/gpg-agent.conf
gpg --batch --quiet --import /key.asc
FPR=$(gpg --batch --with-colons --list-secret-keys | awk -F: "/^fpr/ { print \$10; exit }")
[ -n "$FPR" ] || { echo "no secret key in SIGNING_KEY" >&2; exit 1; }
SIGN="gpg --batch --yes --pinentry-mode loopback --passphrase-file /pass --digest-algo SHA512 --local-user $FPR"
'
RUN() { # image, tools to install, script
  docker run --rm -v "$PKG":/pkg:ro -v "$KEY":/key.asc:ro -v "$PASS":/pass:ro -v "$OUT":/out \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" "$1" bash -c "$2 >/dev/null; ${TRACE:+set -x;} $GPG_SETUP $3
chown -R \$HOST_UID:\$HOST_GID /out"
}

echo "== apt repository"
RUN "$DEBIAN_IMAGE" 'apt-get update -qq && apt-get install -y -qq --no-install-recommends apt-utils gnupg' '
gpg --batch --armor --export "$FPR" > /out/argza.asc
cd /out && mkdir -p apt/pool/main/g/argza && cp /pkg/*.deb apt/pool/main/g/argza/ && cd apt
for arch in amd64 arm64; do
  d=dists/stable/main/binary-$arch; mkdir -p $d
  apt-ftparchive --arch $arch packages pool > $d/Packages
  gzip -9nk $d/Packages
  grep -q "^Architecture: $arch" $d/Packages || { echo "no $arch package" >&2; exit 1; }
done
apt-ftparchive -o APT::FTPArchive::Release::Origin=argza -o APT::FTPArchive::Release::Label=argza \
  -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
  -o APT::FTPArchive::Release::Architectures="amd64 arm64" -o APT::FTPArchive::Release::Components=main \
  -o APT::FTPArchive::Release::Description="argza: https://argza.com" \
  release dists/stable > /tmp/Release
mv /tmp/Release dists/stable/Release
$SIGN --clearsign -o dists/stable/InRelease dists/stable/Release
$SIGN --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release
gpg --batch --export "$FPR" > /tmp/pub.gpg
gpgv --keyring /tmp/pub.gpg dists/stable/InRelease 2>&1 | grep "Good signature" >/dev/null
gpgv --keyring /tmp/pub.gpg dists/stable/Release.gpg dists/stable/Release 2>&1 | grep "Good signature" >/dev/null
echo "  signed with $FPR"
'

echo "== rpm repository"
RUN "$FEDORA_IMAGE" 'dnf -y -q install createrepo_c rpm-sign gnupg2' '
mkdir -p /out/rpm && cp /pkg/*.rpm /out/rpm/ && cd /out/rpm
rpmsign --define "_gpg_name $FPR" --define "_gpg_digest_algo sha512" \
  --define "_gpg_sign_cmd_extra_args --pinentry-mode loopback --passphrase-file /pass" --addsign *.rpm >/dev/null
rpm --import /out/argza.asc
rpm -K *.rpm | grep -v "digests signatures OK$" && { echo "rpm signature check failed" >&2; exit 1; }
createrepo_c -q --general-compress-type=gz .  # gzip: readable by every dnf/yum, old ones too
$SIGN --armor --detach-sign -o repodata/repomd.xml.asc repodata/repomd.xml
'

cat > "$OUT/argza.sources" <<EOF
# /etc/apt/sources.list.d/argza.sources  (key: $BASE_URL/argza.asc -> /etc/apt/keyrings/argza.asc)
Types: deb
URIs: $BASE_URL/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/argza.asc
EOF
cat > "$OUT/argza.repo" <<EOF
# /etc/yum.repos.d/argza.repo
[argza]
name=argza
baseurl=$BASE_URL/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
metadata_expire=6h
gpgkey=$BASE_URL/argza.asc
EOF
echo "== done: $OUT"
find "$OUT" -type f | sed "s|$OUT/|  |" | sort
