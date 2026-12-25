#!/usr/bin/env bash
# End-to-end tests on real distro images. Needs Docker. Usage: test/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
GO="docker run --rm -v $PWD:/src -w /src -v gaps-gocache:/root/.cache -e CGO_ENABLED=0 golang:1.26.12-bookworm"
$GO go test ./...
build() { $GO sh -c "git config --global --add safe.directory /src && GOARCH=$1 go build -trimpath -ldflags '-s -w -buildid=' -o dist/argza-$1 ./cmd/argza"; }
echo "== reproducible build (amd64 twice, same hash) + arm64"
build amd64; a=$(shasum -a 256 dist/argza-amd64 | cut -d' ' -f1)
build amd64; b=$(shasum -a 256 dist/argza-amd64 | cut -d' ' -f1)
[ "$a" = "$b" ] || { echo "FAIL: build is not reproducible"; exit 1; }
build arm64
echo "  ok amd64 $a"
ARCH=${ARCH:-$(docker version -f '{{.Server.Arch}}')}
BIN="--platform linux/$ARCH -v $PWD/dist/argza-$ARCH:/usr/local/bin/argza:ro"
echo "== testing on linux/$ARCH"
fail() { echo "FAIL: $*"; exit 1; }
SECRETS='AKIAIOSFODNN7EXAMPLE|hunter2-super-secret'

echo "== distro matrix: never crash, valid JSON, every check reports"
for img in ubuntu:24.04 ubuntu:22.04 debian:12 rockylinux:9 almalinux:9 amazonlinux:2023 alpine:3.21 fedora:41; do
  out=$(docker run --rm $BIN "$img" argza scan --json) || true
  n=$(echo "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len({f["id"] for f in d["findings"]}))')
  [ "$n" -ge 33 ] || fail "$img: only $n checks reported"
  if echo "$out" | grep -q '"internal error in check"'; then fail "$img: a check panicked"; fi
  echo "  ok $img ($n checks)"
done

echo "== planted misconfigurations are all caught"
docker build -q --platform linux/$ARCH -t gaps-planted test/planted >/dev/null
docker build -q --platform linux/$ARCH -t gaps-planted-rhel test/planted-rhel >/dev/null
json=$(docker run --rm $BIN gaps-planted scan --json) && fail "exit code should be 2" || true
for id in NET-0001 DOCK-0001 SEC-0001 SSH-0001 SSH-0002 UPD-0001; do
  echo "$json" | python3 -c "import json,sys; d=json.load(sys.stdin); assert any(f['id']=='$id' and f['status']=='fail' for f in d['findings']), '$id'" || fail "$id not caught"
done
if echo "$json" | grep -q '"port": "5432"'; then fail "localhost-only 5432 was flagged"; fi
echo "  ok all 6 caught as root, localhost DB not flagged"
st() { python3 -c "import json,sys; d=json.load(sys.stdin); print(','.join(sorted({f['status'] for f in d['findings'] if f['id']=='$1'})))"; }
json=$(docker run --rm --user nobody $BIN gaps-planted scan --json || true)
# a check may also add "unknown" for folders nobody can't read: the finding itself must still be there
for id in NET-0001 DOCK-0001 SEC-0001 UPD-0001; do case ",$(echo "$json" | st $id)," in *,fail,*) ;; *) fail "$id not caught as nobody";; esac; done
[ "$(echo "$json" | st SSH-0001)" = unknown ] || fail "unprivileged SSH-0001 must be unknown (root-only drop-in), got $(echo "$json" | st SSH-0001)"
echo "  ok unprivileged: 4 caught, SSH honestly 'unknown' (root-only drop-in), no false pass"
json=$(docker run --rm --user nobody $BIN gaps-planted-rhel scan --json || true)
[ "$(echo "$json" | st SSH-0001)" = unknown ] || fail "rhel nobody SSH-0001 should be unknown"
for id in NET-0001 DOCK-0001 SEC-0001 UPD-0001; do case ",$(echo "$json" | st $id)," in *,fail,*) ;; *) fail "rhel $id not caught as nobody";; esac; done
json=$(docker run --rm $BIN gaps-planted-rhel scan --json || true)
[ "$(echo "$json" | st SSH-0001)" = fail ] || fail "rhel root SSH-0001 should fail"
echo "  ok rocky 9: as nobody SSH unknown + 4 caught; as root SSH caught"

echo "== no planted secret in any output format, as root and as an unprivileged user"
for img in gaps-planted gaps-planted-rhel; do for who in root nobody; do
  for args in "scan" "scan --all" "scan --json" "explain SEC-0001" "explain SSH-0001"; do
    o=$(docker run --rm --user $who $BIN $img $args 2>&1 || true)
    if echo "$o" | grep -Eq "$SECRETS"; then fail "secret leaked ($img $who: $args)"; fi
  done
done; done
o=$(docker run --rm $BIN gaps-planted scan --all || true)
echo "$o" | grep -q 'REDACTED len=20' || fail "secret-looking path was not masked by the redactor"
echo "  ok"

echo "== never runs another program, never opens a secret file"
tr=$(docker run --rm --cap-add SYS_PTRACE --entrypoint sh $BIN gaps-planted -c \
  'strace -f -e trace=execve,openat -o /tmp/t argza scan >/dev/null 2>&1; cat /tmp/t')
[ "$(echo "$tr" | grep -c 'execve(')" -eq 1 ] || fail "argza executed another program"
if echo "$tr" | grep -E 'openat\(.*(\.env|_history|shadow|id_[a-z0-9]+")' | grep -v ENOENT; then fail "opened a secret file"; fi
echo "  ok (1 execve = argza itself; .env only stat'ed)"

echo "== MCP server (AI interface)"
python3 test/mcp_test.py "$PWD/dist/argza-$ARCH:/usr/local/bin/argza:ro" gaps-planted

echo "ALL TESTS PASSED"
