#!/usr/bin/env python3
"""Read BuildManifest.plist directly from an IPSW without extracting the archive.

This is a metadata inspection tool. It does not sign, authorize, or perform restores.
"""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import sys
import zipfile
from pathlib import PurePosixPath
from typing import Any

MAX_MANIFEST_BYTES = 16 * 1024 * 1024

COMPONENTS = (
    "SEP", "BasebandFirmware", "RestoreRamDisk", "KernelCache", "iBSS",
    "iBEC", "DeviceTree", "StaticTrustCache", "Cryptex1", "Cryptex1SystemOS",
    "OS", "SystemVolume", "Firmware",
)


def find_manifest(archive: zipfile.ZipFile) -> str:
    matches = [
        name for name in archive.namelist()
        if PurePosixPath(name).name.lower() == "buildmanifest.plist"
        and len(PurePosixPath(name).parts) == 1
    ]
    if not matches:
        raise FileNotFoundError("No root BuildManifest.plist found in this IPSW.")
    if len(matches) > 1:
        raise ValueError("Multiple root BuildManifest.plist entries found; refusing ambiguous input.")
    return matches[0]


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (str, int)):
        return str(value)
    return None


def inspect_manifest(data: bytes, product_filter: str | None = None) -> dict[str, Any]:
    manifest = plistlib.loads(data)
    if not isinstance(manifest, dict):
        raise ValueError("BuildManifest root is not a dictionary.")

    products = manifest.get("SupportedProductTypes", [])
    if not isinstance(products, list):
        products = []
    identities = manifest.get("BuildIdentities", [])
    if not isinstance(identities, list):
        identities = []

    identity_rows = []
    for index, identity in enumerate(identities):
        if not isinstance(identity, dict):
            continue
        info = identity.get("Info", {})
        info = info if isinstance(info, dict) else {}
        components = identity.get("Manifest", {})
        components = components if isinstance(components, dict) else {}
        present = sorted(key for key in COMPONENTS if key in components)
        identity_rows.append({
            "index": index,
            "device_class": _as_text(info.get("DeviceClass")),
            "variant": _as_text(info.get("Variant")),
            "restore_behavior": _as_text(info.get("RestoreBehavior")),
            "ap_chip_id": _as_text(info.get("ApChipID")),
            "ap_board_id": _as_text(info.get("ApBoardID")),
            "manifest_components": present,
            "component_count": len(components),
        })

    product_supported = None
    if product_filter:
        product_supported = product_filter.casefold() in {
            str(product).casefold() for product in products
        }

    return {
        "product_version": _as_text(manifest.get("ProductVersion")),
        "build_version": _as_text(manifest.get("ProductBuildVersion")),
        "supported_product_types": products,
        "product_filter": product_filter,
        "product_filter_supported": product_supported,
        "build_identity_count": len(identity_rows),
        "build_identities": identity_rows,
        "note": "BuildManifest metadata only. Component presence does not prove SEP/baseband/Cryptex compatibility or restore authorization.",
    }


def inspect_ipsw(path: str, product_filter: str | None = None) -> dict[str, Any]:
    try:
        with zipfile.ZipFile(path, "r") as archive:
            manifest_path = find_manifest(archive)
            info = archive.getinfo(manifest_path)
            # Bound decompression before reading an archive member.
            if info.file_size > MAX_MANIFEST_BYTES:
                raise ValueError(
                    f"BuildManifest.plist exceeds the {MAX_MANIFEST_BYTES}-byte safety limit."
                )
            # Read only the manifest member; do not extract the IPSW.
            raw = archive.read(manifest_path)
            if len(raw) != info.file_size:
                raise ValueError("BuildManifest size did not match ZIP metadata.")
            report = inspect_manifest(raw, product_filter)
            report["ipsw"] = path
            report["manifest_path"] = manifest_path
            report["manifest_size_bytes"] = info.file_size
            report["archive_size_bytes"] = os.path.getsize(path)
            return report
    except zipfile.BadZipFile as exc:
        raise ValueError("Input is not a valid ZIP/IPSW archive.") from exc


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Inspect an IPSW BuildManifest without extracting the firmware. Does not authorize restores."
    )
    parser.add_argument("ipsw", help="Path to the .ipsw file")
    parser.add_argument("--product", help="Check whether a product type (e.g. iPhone14,4) is listed")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args()

    try:
        report = inspect_ipsw(args.ipsw, args.product)
    except (OSError, ValueError, plistlib.InvalidFileException, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("IPSW BuildManifest report")
    print(f"iOS version:       {report['product_version'] or 'unknown'}")
    print(f"Build:             {report['build_version'] or 'unknown'}")
    print(f"Manifest:          {report['manifest_path']}")
    print(f"Build identities:  {report['build_identity_count']}")
    if args.product:
        status = "YES" if report["product_filter_supported"] else "NO"
        print(f"{args.product} listed:  {status}")
    print("\nSupported product types:")
    for product in report["supported_product_types"]:
        print(f"  - {product}")
    print("\nBuild identity metadata:")
    for row in report["build_identities"]:
        print(
            f"  [{row['index']}] class={row['device_class'] or '?'} "
            f"variant={row['variant'] or '?'} "
            f"restore={row['restore_behavior'] or '?'} "
            f"components={row['component_count']}"
        )
        if row["manifest_components"]:
            print("      notable: " + ", ".join(row["manifest_components"]))
    print("\nIMPORTANT: This is metadata inspection only. It cannot sign firmware or bypass Apple's restore checks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
