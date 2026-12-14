#!/bin/sh
# Package only the tested binary, launchers and notices.
set -eu
cd "$(dirname "$0")"
sh build_macos.sh --universal
python3 local-patcher/macos/tests/test_macos.py
binary=target/macos/ag-local-patch
/usr/bin/xcrun lipo "$binary" -verify_arch arm64 x86_64
/usr/bin/codesign --verify --strict --all-architectures "$binary"
version=$("$binary" --version | awk '{print $2}')
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
name="ag-local-patch-macos-universal-$version"
mkdir -p dist
stage=$(mktemp -d "$PWD/target/macos/pkg.XXXXXX")
trap 'rm -rf "$stage"' EXIT
root="$stage/$name"
mkdir "$root"
install -m 755 "$binary" "$root/ag-local-patch"
install -m 755 test_macos_desktop.sh "$root/Test Antigravity Copy.command"
cp docs/MACOS.md LICENSE "$root/"
commit=${GITHUB_SHA:-$(git rev-parse HEAD)}
printf 'version=%s\ncommit=%s\narchitectures=arm64,x86_64\n' "$version" "$commit" > "$root/BUILDINFO"
(cd "$root" && shasum -a 256 ag-local-patch 'Test Antigravity Copy.command' MACOS.md LICENSE BUILDINFO > SHA256SUMS)
COPYFILE_DISABLE=1 tar -czf "dist/$name.tar.gz" -C "$stage" "$name"
(cd dist && shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256")

mkdir "$stage/check"
(cd dist && shasum -a 256 -c "$name.tar.gz.sha256")
tar -xzf "dist/$name.tar.gz" -C "$stage/check"
(cd "$stage/check/$name" && shasum -a 256 -c SHA256SUMS && ./ag-local-patch --version)
