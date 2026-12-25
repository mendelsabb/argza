#!/usr/bin/env bash
# Distribution test: packages, signed apt/dnf repos and install.sh, end to end, against a local staging
# web server in Docker. Needs Docker. Usage: test/pkg.sh   (PLATFORMS="linux/arm64 linux/amd64" by default
# tests ubuntu:24.04 and rockylinux:9 on both architectures, the rest on the Docker host's architecture.)
#
# 1. builds 0.1.0 and 0.1.1 .deb/.rpm, and repos signed with a throwaway key made in a container
# 2. install.sh on 8 distros -> argza version, user, alerts.conf 0600, nothing enabled
# 3. upgrade to 0.1.1 through apt/dnf (Alpine: install.sh again)
# 4. remove/purge keeps /etc/argza
# 5. tampering is refused: wrong key, edited Packages, edited InRelease, edited repomd.xml, rpm signed by
#    another key, binary that doesn't match checksums.txt
set -euo pipefail
cd "$(dirname "$0")/.."
ST=dist/stage
NET=gw-stage
TMP=$(mktemp -d)
cleanup() { docker ps -aq --filter name=gw-t --filter name=gw-www | xargs docker rm -f >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "  ok $*"; }
DEB=debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
FED=fedora:41@sha256:f1a3fab47bcb3c3ddf3135d5ee7ba8b7b25f2e809a47440936212a3a50957f3d
HOSTARCH=$(docker version -f '{{.Server.Arch}}')

echo "== throwaway signing keys (made in a container, deleted at the end, never in the repo)"
docker run --rm -v "$TMP":/k $DEB bash -c '
apt-get update -qq && apt-get install -y -qq gnupg >/dev/null 2>&1; export GNUPGHOME=$(mktemp -d)
gen() { printf "Key-Type: RSA\nKey-Length: 4096\nKey-Usage: sign\nName-Real: %s\nExpire-Date: 7d\n%%no-protection\n" "$1" | gpg --batch --quiet --gen-key
  gpg --batch --armor --export-secret-keys "$1" > /k/$2.key; gpg --batch --armor --export "$1" > /k/$2.pub.asc; }
gen "argza TEST key (throwaway)" test; gen "ATTACKER key (throwaway)" attacker; chown -R '"$(id -u)"' /k'
ok "test + attacker RSA-4096 keys"

echo "== packages and repos"
rm -rf $ST && mkdir -p $ST
for v in 0.1.0 0.1.1; do scripts/build-packages.sh $v $ST/pkg-$v >/dev/null 2>&1 || fail "build-packages $v"; done
mkdir -p $ST/pkg-both && cp $ST/pkg-0.1.0/*.{deb,rpm} $ST/pkg-0.1.1/*.{deb,rpm} $ST/pkg-both/
release() { # repo dir, binaries dir: the GitHub releases layout the Alpine path downloads from
  mkdir -p "$1/releases/latest/download"
  for a in amd64 arm64; do cp "$2/argza-linux-$a" "$1/releases/latest/download/"; done
  (cd "$1/releases/latest/download" && shasum -a 256 argza-linux-* > checksums.txt)
  scripts/pin-key.sh install.sh "$1/argza.asc" > "$1/install"
}
scripts/build-repos.sh $ST/pkg-0.1.0 "$TMP/test.key" $ST/v1 >/dev/null 2>&1 || fail "build-repos v1"
scripts/build-repos.sh $ST/pkg-both "$TMP/test.key" $ST/v2 >/dev/null 2>&1 || fail "build-repos v2"
release $ST/v1 $ST/pkg-0.1.0/build; release $ST/v2 $ST/pkg-0.1.1/build
ok "0.1.0 and 0.1.1: $(ls $ST/pkg-0.1.0/*.deb $ST/pkg-0.1.0/*.rpm | wc -l | tr -d ' ') packages each, repos signed"

echo "== tampered copies of the repo"
for t in badkey badpackages badinrelease badrepomd badrpmsig badbinary; do cp -R $ST/v1 $ST/$t; done
cp "$TMP/attacker.pub.asc" $ST/badkey/argza.asc                       # someone swaps the key
for a in amd64 arm64; do                                                  # someone edits a package list
  p=$ST/badpackages/apt/dists/stable/main/binary-$a/Packages
  sed -i.orig 's/^Homepage: .*/Homepage: https:\/\/evil.example/' $p && rm $p.orig && gzip -9nkf $p
done
sed -i.orig 's/^Suite: stable/Suite: stab1e/' $ST/badinrelease/apt/dists/stable/InRelease && rm $ST/badinrelease/apt/dists/stable/InRelease.orig
sed -i.orig 's/<revision>/<revision>666/' $ST/badrepomd/rpm/repodata/repomd.xml && rm $ST/badrepomd/rpm/repodata/repomd.xml.orig
printf 'x' >> $ST/badbinary/releases/latest/download/argza-linux-$HOSTARCH # binary changed after checksums
# rpms signed with the attacker's key, in a repo whose metadata is correctly signed with the real key
docker run --rm -v "$PWD/$ST/badrpmsig/rpm":/r -v "$PWD/$ST/pkg-0.1.0":/pkg:ro -v "$TMP":/k:ro $FED bash -c '
dnf -y -q install createrepo_c rpm-sign gnupg2 >/dev/null 2>&1; export GNUPGHOME=$(mktemp -d)
gpg --batch -q --import /k/attacker.key /k/test.key
A=$(gpg --with-colons -K "ATTACKER" | awk -F: "/^fpr/{print \$10; exit}"); T=$(gpg --with-colons -K "TEST" | awk -F: "/^fpr/{print \$10; exit}")
cd /r && rm -rf *.rpm repodata && cp /pkg/*.rpm . && rpmsign --define "_gpg_name $A" --addsign *.rpm >/dev/null 2>&1
createrepo_c -q --general-compress-type=gz . && gpg --batch --yes -u $T --armor --detach-sign repodata/repomd.xml
chown -R '"$(id -u)"' /r'
ok "6 tampered variants"

echo "== staging server (http://stage:8000, current -> v1)"
docker network create $NET >/dev/null
# the served tree lives inside the container (symlinks to the mounted builds), so flipping "current" from
# v1 to v2 is instant: a symlink changed on the Mac side can be cached stale by Docker's file sharing
docker run -d --name gw-www --network $NET --network-alias stage -p 127.0.0.1:18080:8000 -v "$PWD/$ST":/stage:ro --entrypoint sh gaps-systemd -c \
  'mkdir -p /srv && for d in /stage/*; do ln -s "$d" /srv/; done && ln -s /stage/v1 /srv/current && exec python3 -m http.server 8000 --directory /srv' >/dev/null
flip() { docker exec gw-www ln -sfn "/stage/$1" /srv/current; }
sleep 1
curl -fsS http://127.0.0.1:18080/current/argza.asc | grep 'BEGIN PGP PUBLIC KEY' >/dev/null || fail "staging server"
ok "serving $ST"

U=http://stage:8000
ENV="ARGZA_BASE_URL=$U/current ARGZA_RELEASES_URL=$U/current/releases/latest/download"
# how each distro gets curl/wget before running the one-liner (a real user already has one)
prep() { case "$1" in
  ubuntu*|debian*) echo 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl >/dev/null' ;;
  *) echo true ;; esac; }
get() { case "$1" in alpine*) echo "wget -qO- $U/current/install" ;; *) echo "curl -fsSL $U/current/install" ;; esac; }

IMAGES="ubuntu:24.04 ubuntu:22.04 debian:12 rockylinux:9 almalinux:9 fedora:41 amazonlinux:2023 alpine:3.21"
CASES=""
for img in $IMAGES; do CASES="$CASES $img@linux/$HOSTARCH"; done
OTHER=$([ "$HOSTARCH" = arm64 ] && echo amd64 || echo arm64)
for img in ubuntu:24.04 rockylinux:9; do CASES="$CASES $img@linux/$OTHER"; done

echo "== install.sh on each distro"
n=0
for c in $CASES; do
  img=${c%@*}; plat=${c#*@}; n=$((n+1)); name=gw-t$n
  docker run -d --name $name --platform $plat --network $NET $img sleep 3600 >/dev/null
  docker exec $name sh -c "$(prep $img)" >/dev/null 2>&1 || fail "$c: prep"
  out=$(docker exec $name sh -c "$(get $img) | $ENV sh" 2>&1) || { echo "$out" | tail -20; fail "$c: install.sh"; }
  echo "$out" | tail -1 | grep 'Next step:  sudo argza' >/dev/null || fail "$c: no next step"
  v=$(docker exec $name argza version); [ "$v" = "argza 0.1.0" ] || fail "$c: version '$v'"
  if [ "$img" != alpine:3.21 ]; then
    docker exec $name sh -c 'grep -q "^argza:" /etc/passwd' || fail "$c: no argza user"
    [ "$(docker exec $name stat -c %a /etc/argza/alerts.conf)" = 600 ] || fail "$c: alerts.conf not 0600"
    docker exec $name sh -c '! ls /etc/systemd/system/*.wants/argza.service 2>/dev/null' || fail "$c: something enabled the service"
    docker exec $name sh -c 'test -f /usr/lib/systemd/system/argza.service && test ! -e /usr/local/bin/argza && test ! -e /etc/systemd/system/argza.service' || fail "$c: layout"
    how=$(docker exec $name sh -c 'command -v apt-get >/dev/null && echo apt || echo dnf')
  else
    how=binary
  fi
  # the admin's secret alert settings: must survive upgrade and removal
  docker exec $name sh -c 'mkdir -p /etc/argza && printf "ntfy https://ntfy.sh/secret-topic-123\n" > /etc/argza/alerts.conf'
  if [ $how = binary ]; then ok "$c: $v via binary (SHA-256 checked) in /usr/local/bin"
  else ok "$c: $v via $how, user + alerts.conf 0600, service not enabled"; fi
done

echo "== upgrade to 0.1.1 (current -> v2)"
flip v2
n=0
for c in $CASES; do
  img=${c%@*}; n=$((n+1)); name=gw-t$n
  case $img in
    ubuntu*|debian*) cmd='apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq' ;;
    alpine*) cmd="$(get $img) | $ENV sh" ;;
    *) cmd='dnf -y -q --refresh upgrade' ;;
  esac
  out=$(docker exec $name sh -c "$cmd" 2>&1) || { echo "$out" | tail; fail "$c: upgrade"; }
  v=$(docker exec $name argza version); [ "$v" = "argza 0.1.1" ] || fail "$c: after upgrade '$v'"
  docker exec $name grep -q secret-topic-123 /etc/argza/alerts.conf || fail "$c: upgrade touched alerts.conf"
  ok "$c: upgraded to 0.1.1, alerts.conf untouched"
done

echo "== remove / purge keeps /etc/argza"
n=0
for c in $CASES; do
  img=${c%@*}; n=$((n+1)); name=gw-t$n
  case $img in
    ubuntu*|debian*) cmd='DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq argza' ;;
    alpine*) docker rm -f $name >/dev/null; ok "$c: (binary install, nothing to remove)"; continue ;;
    *) cmd='dnf -y -q remove argza' ;;
  esac
  docker exec $name sh -c "$cmd" >/dev/null 2>&1 || fail "$c: remove"
  docker exec $name sh -c '! command -v argza' >/dev/null || fail "$c: still installed"
  docker exec $name grep -q secret-topic-123 /etc/argza/alerts.conf || fail "$c: removal deleted /etc/argza"
  docker exec $name sh -c 'test ! -e /usr/lib/systemd/system/argza.service' || fail "$c: unit left behind"
  docker rm -f $name >/dev/null
  how=removed; case $img in ubuntu*|debian*) how=purged ;; esac
  ok "$c: $how, /etc/argza/alerts.conf kept"
done

echo "== tampering is refused"
refused() { # image, variant, expected reason (regex), label
  local out
  docker rm -f gw-tamper >/dev/null 2>&1 || true
  docker run -d --name gw-tamper --network $NET "$1" sleep 600 >/dev/null
  docker exec gw-tamper sh -c "$(prep "$1")" >/dev/null 2>&1
  out=$(docker exec gw-tamper sh -c "$(get "$1" | sed "s|/current/|/$2/|") | ARGZA_BASE_URL=$U/$2 ARGZA_RELEASES_URL=$U/$2/releases/latest/download sh" 2>&1) &&
    { echo "$out" | tail; fail "$1 $2: install succeeded"; }
  docker exec gw-tamper sh -c '! command -v argza' >/dev/null || fail "$1 $2: argza got installed"
  echo "$out" | grep -E "$3" >/dev/null || { echo "$out" | tail -8; fail "$1 $2: refused, but not for the expected reason"; }
  ok "$1 $4: refused ($(echo "$out" | grep -Eo "$3" | head -1))"
  docker rm -f gw-tamper >/dev/null
}
refused ubuntu:24.04 badkey 'does not match the key pinned' "repo signed by a key that isn't the one installed"
refused ubuntu:24.04 badinrelease 'BADSIG [0-9A-F]+|invalid signature' "edited InRelease"
refused ubuntu:24.04 badpackages 'Hash Sum mismatch|File has unexpected size' "edited Packages list"
refused debian:12 badinrelease 'BADSIG [0-9A-F]+|invalid signature' "edited InRelease"
refused rockylinux:9 badkey 'does not match the key pinned' "wrong key"
refused rockylinux:9 badrepomd 'GPG signature verification error|Bad GPG signature|repomd.xml.*signature' "edited repomd.xml"
refused rockylinux:9 badrpmsig 'GPG check FAILED|not signed|NOKEY|public key.*not installed|Public key for .* is not installed' "rpm signed by another key"
refused fedora:41 badrepomd 'repomd.xml GPG signature verification error: Bad PGP signature' "edited repomd.xml (dnf5)"
refused fedora:41 badrpmsig 'GPG check FAILED|NOKEY|not signed|signature.*(fail|invalid|bad)|OpenPGP check for package' "rpm signed by another key (dnf5)"
refused alpine:3.21 badbinary 'SHA-256 mismatch' "binary changed after checksums.txt"

echo "ALL PACKAGE TESTS PASSED"
