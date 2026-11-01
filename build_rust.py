#!/usr/bin/env python3
"""Build only this fork's offline Windows patcher; never fetch release binaries."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys


TARGETS = ("x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target",
        choices=TARGETS,
        help="MSVC target; defaults to the native Windows architecture",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use only dependencies already cached by Cargo",
    )
    options = parser.parse_args()
    if os.name != "nt":
        parser.error("Build Windows releases on Windows with the MSVC tools and Windows SDK.")
    cargo = shutil.which("cargo")
    if cargo is None:
        parser.error("Cargo is not installed. Install the pinned Rust toolchain first.")

    root = Path(__file__).resolve().parent
    command = [
        cargo,
        "build",
        "--locked",
        "--release",
        "--bin",
        "ag-local-patch",
    ]
    if options.target:
        command.extend(("--target", options.target))
    if options.offline:
        command.append("--offline")
    # Cargo may fetch declared dependencies unless --offline is specified.
    # There is no binary downloader, generated secret, or upstream build script.
    result = subprocess.run(command, cwd=root, check=False)
    if result.returncode:
        return result.returncode
    output = root / "target"
    if options.target:
        output /= options.target
    output = output / "release" / "ag-local-patch.exe"
    print(f"Built: {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
