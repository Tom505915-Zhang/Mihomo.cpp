#!/bin/sh
set -eu
cd "$(dirname "$0")"
case "$(uname -s)" in
  Darwin) set -- -framework CoreFoundation -framework Security -framework SystemConfiguration -lresolv
          : "${CXX:=/usr/bin/clang++}"; export CC="${CC:-/usr/bin/clang}" ;;
  Linux) set -- -ldl -lresolv; : "${CXX:=g++}" ;;
  *) echo "Use build-quic.ps1 for Windows" >&2; exit 1 ;;
esac
command -v go >/dev/null || { echo 'Install Go 1.25.5+ first' >&2; exit 1; }
(cd quic && CGO_ENABLED=1 go build -mod=readonly -buildvcs=false -trimpath -buildmode=c-archive -ldflags="-s -w" -o ripple.a .)
"$CXX" -std=c++17 -O2 -pthread -DRIPPLE_QUIC Ripple.cpp quic/ripple.a "$@" -o ripple-quic
./ripple-quic direct.yaml --check
