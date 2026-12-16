#!/usr/bin/env python3
"""Read-only SHSH2/plist metadata inspector; never contacts Apple or restores."""
from __future__ import annotations
import argparse
import plistlib
from pathlib import Path
from typing import Any

MAX_BLOB_BYTES = 16 * 1024 * 1024

SAFE_KEYS = {"ProductType", "ProductVersion", "BuildVersion", "ApChipID",
             "ApBoardID", "UniqueBuildID", "RestoreBehavior"}

def walk(value: Any, prefix: str = ""):
    if isinstance(value, dict):
        for key, child in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            yield name, child
            yield from walk(child, name)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk(child, f"{prefix}[{index}]")

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("blob", type=Path, help="Local .shsh2 or plist file")
    args = parser.parse_args()
    if not args.blob.is_file():
        parser.error(f"File not found: {args.blob}")
    try:
        size = args.blob.stat().st_size
        if size > MAX_BLOB_BYTES:
            print(f"Blob exceeds the {MAX_BLOB_BYTES}-byte safety limit.")
            return 2
        data = plistlib.loads(args.blob.read_bytes())
    except Exception as exc:
        print(f"Could not parse plist: {exc}")
        return 2
    if not isinstance(data, dict):
        print("Top-level plist object is not a dictionary.")
        return 2
    print(f"File: {args.blob.name}")
    print("Sensitive ECID/nonce/generator/identifier values are intentionally hidden.")
    found = False
    for key, value in walk(data):
        leaf = key.rsplit(".", 1)[-1].casefold()
        safe_keys = {item.casefold() for item in SAFE_KEYS}
        if leaf in safe_keys and isinstance(value, (str, int, float, bool)):
            print(f"{key}: {value}")
            found = True
    if not found:
        print("No common product/build metadata keys found; formats vary.")
    print("Inspection only; no restore attempted.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
