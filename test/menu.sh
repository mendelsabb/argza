#!/bin/sh
# Interactive menu test: real key presses in a pseudo-terminal (arrows, numbers, q, Ctrl-C, Enter).
set -eu
cd "$(dirname "$0")/.."
arch=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
docker run --rm -v "$PWD/dist":/d:ro -v "$PWD/test":/t:ro ubuntu:24.04 sh -c \
  "apt-get -qq update >/dev/null && apt-get -qq install -y python3-pyte >/dev/null 2>&1 && python3 /t/menu_test.py /d/argza-$arch"
