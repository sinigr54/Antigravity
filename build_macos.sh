#!/bin/sh
set -eu
cd "$(dirname "$0")"
test "$(uname -s)" = Darwin || { echo "macOS required" >&2; exit 1; }
mkdir -p target/macos
export MACOSX_DEPLOYMENT_TARGET=13.0
binary=target/macos/ag-local-patch
compile_arch() {
    /usr/bin/xcrun swiftc -target "$1-apple-macosx$MACOSX_DEPLOYMENT_TARGET" \
        -O -whole-module-optimization -warnings-as-errors local-patcher/macos/*.swift -o "$2"
}
case "${1:-native}" in
    native) compile_arch "$(uname -m)" "$binary" ;;
    --universal)
        for arch in arm64 x86_64; do compile_arch "$arch" "$binary.$arch"; done
        /usr/bin/xcrun lipo -create "$binary.arm64" "$binary.x86_64" -output "$binary"
        /usr/bin/xcrun lipo "$binary" -verify_arch arm64 x86_64
        ;;
    *) echo "Usage: sh build_macos.sh [--universal]" >&2; exit 2 ;;
esac
/usr/bin/codesign --force --sign - --timestamp=none "$binary"
/usr/bin/codesign --verify --strict --all-architectures "$binary"
"$binary" --version
