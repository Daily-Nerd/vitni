#!/bin/sh
# The one recipe for the released vitni-verify binaries, used by CI, by the
# release workflow and by anyone rebuilding a release.
#
#   GOOS=<os> GOARCH=<arch> go/build-release.sh <absolute output path>
#
# The Go version is the one in go/release-toolchain. Go runs in a closed
# environment, so settings exported by the caller cannot change the bytes.
set -eu

die() {
  echo "build-release.sh: $*" >&2
  exit 1
}

[ "$#" -eq 1 ] || die "usage: GOOS=<os> GOARCH=<arch> go/build-release.sh <absolute output path>"
out=$1
case $out in
  /*) ;;
  *) die "the output path must be absolute, got '$out'" ;;
esac
[ ! -d "$out" ] || die "the output path '$out' is a directory, give the path of the file to write"
case $out in
  */) die "the output path '$out' ends in a slash, give the path of the file to write" ;;
esac
[ -n "${HOME:-}" ] || die "set HOME, go keeps its caches and downloaded toolchains under it"
[ -n "${GOOS:-}" ] || die "set GOOS to the target operating system"
[ -n "${GOARCH:-}" ] || die "set GOARCH to the target architecture"

unset CDPATH
cd "$(dirname "$0")"
pin=$(cat release-toolchain)
printf '%s\n' "$pin" | awk 'NR > 1 || !/^[0-9]+\.[0-9]+\.[0-9]+$/ { exit 1 }' ||
  die "go/release-toolchain must hold one line, X.Y.Z"

closed_go() {
  env -i PATH="$PATH" HOME="$HOME" ${GOCACHE:+GOCACHE="$GOCACHE"} GOOS="$GOOS" GOARCH="$GOARCH" \
    GOTOOLCHAIN="go$pin" GOENV=off GOWORK=off CGO_ENABLED=0 go "$@"
}

got=$(closed_go env GOVERSION)
[ "$got" = "go$pin" ] || die "toolchain is $got, pinned go$pin. Install Go 1.21 or newer, which fetches the pinned toolchain, or install go$pin."

closed_go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$out" ./cmd/vitni-verify
