#!/usr/bin/env bash
# Builds argza .deb and .rpm packages for amd64 and arm64 with nfpm, in Docker.
#
#   scripts/build-packages.sh VERSION [OUT_DIR]        (default OUT_DIR: dist/pkg)
#
# BIN_DIR=dir   use existing static binaries dir/argza-linux-{amd64,arm64} instead of building them
#               (the release workflow passes the binaries it already built, checksummed and signed)
# MAINTAINER    package maintainer field
# SOURCE_DATE_EPOCH  timestamps inside the packages (default: last commit), for reproducible packages
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${1:?usage: scripts/build-packages.sh VERSION [OUT_DIR]}
VERSION=${VERSION#v}
OUT=${2:-dist/pkg}
case "$OUT" in /*) echo "OUT_DIR must be inside the repo (it is mounted into containers)" >&2; exit 64 ;; esac
GO_IMAGE=golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0
NFPM_IMAGE=goreleaser/nfpm:v2.49.2@sha256:e99e1949b642d2062086ad5d26e83259ff063ee5e05d7dfec2d031af6d3e9c61
MAINTAINER=${MAINTAINER:-"Mendel Sabbagh <mendel.sabb27@gmail.com>"}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}

mkdir -p "$OUT/build"
GO="docker run --rm -v $PWD:/src -w /src -v gaps-gocache:/root/.cache -e CGO_ENABLED=0 $GO_IMAGE"
if [ -z "${BIN_DIR:-}" ]; then
  BIN_DIR=$OUT/build
  for a in amd64 arm64; do
    $GO go build -buildvcs=false -trimpath -ldflags "-s -w -buildid= -X main.version=$VERSION" -o "$BIN_DIR/argza-linux-$a" ./cmd/argza
  done
fi
# the unit the package ships, from the same code that writes it on a hand install
$GO go run -buildvcs=false ./cmd/argza install --print --package > "$OUT/build/argza.service"
grep -q '^ExecStart=/usr/bin/argza watch$' "$OUT/build/argza.service"

for a in amd64 arm64; do
  # nfpm expands only some fields from the environment, so fill the template here
  sed -e "s|\${GOARCH}|$a|" -e "s|\${VERSION}|$VERSION|" -e "s|\${MAINTAINER}|$MAINTAINER|" \
      -e "s|\${BIN}|$BIN_DIR/argza-linux-$a|" -e "s|\${UNIT}|$OUT/build/argza.service|" \
      packaging/nfpm.yaml > "$OUT/build/nfpm-$a.yaml"
  if grep -n '\${' "$OUT/build/nfpm-$a.yaml" | grep -v '^ *[0-9]*:#'; then echo "unfilled variable" >&2; exit 1; fi
  for fmt in deb rpm; do
    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src -e SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
      "$NFPM_IMAGE" package -f "$OUT/build/nfpm-$a.yaml" -p "$fmt" -t "$OUT" >/dev/null
  done
done
ls -1 "$OUT"/*.deb "$OUT"/*.rpm
