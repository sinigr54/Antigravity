#!/bin/sh
set -eu
if [ "$(uname -s)" = Darwin ]; then
    here=$(CDPATH= cd "$(dirname "$0")" && pwd)
    tool="$here/target/macos/ag-local-patch"
    if [ -x "$tool" ]; then exec "$tool" "$@"; fi
    echo "Сначала выполните sh build_macos.sh" >&2
else
    echo "On Windows, run ag-local-patch.exe or the local tui.ps1 launcher." >&2
fi
exit 1
