#!/usr/bin/env python3
"""Offline comparison of a captured TSS request with an IPSW BuildManifest.

This is metadata matching only. It cannot create or validate Apple's ticket.
"""
from __future__ import annotations

import argparse
import json
import plistlib
import zipfile
from pathlib import Path
from typing import Any

MAX_MANIFEST_BYTES = 16 * 1024 * 1024

from request_analyzer import decode_payload


def _norm(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.hex().lower()
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, int):
        return str(value).lower()
    if isinstance(value, str):
        value = value.strip().lower()
        if value.startswith("0x"):
            try:
                return str(int(value, 16))
            except ValueError:
                pass
        return value
    return None


def _get(mapping: dict, *names):
    """Get a normalized key, refusing conflicting spelling aliases."""
    wanted = {n.lower().replace("_", "").replace("-", "") for n in names}
    matches = [value for key, value in mapping.items()
               if str(key).lower().replace("_", "").replace("-", "") in wanted]
    if not matches:
        return None
    normalized = [_norm(value) for value in matches]
    if len(set(normalized)) > 1:
        raise ValueError(f"Conflicting aliases for field: {', '.join(names)}")
    return matches[0]


def _digest_map(container: Any) -> dict[str, str]:
    if not isinstance(container, dict):
        return {}
    result = {}
    for name, entry in container.items():
        if not isinstance(entry, dict):
            continue
        digest = _get(entry, "Digest")
        normal = _norm(digest)
        if normal is not None:
            result[str(name)] = normal
    return result


def _identity_report(request: dict, identity: dict, index: int,
                     product_supported: bool | None,
                     build_version_matches: bool | None) -> dict:
    info = identity.get("Info", {})
    info = info if isinstance(info, dict) else {}
    request_chip = _norm(_get(request, "ApChipID"))
    request_board = _norm(_get(request, "ApBoardID"))
    identity_chip = _norm(_get(info, "ApChipID"))
    identity_board = _norm(_get(info, "ApBoardID"))

    checks = {}
    for label, requested, candidate in (
        ("ApChipID", request_chip, identity_chip),
        ("ApBoardID", request_board, identity_board),
    ):
        checks[label] = ("MATCH" if requested == candidate else
                         "MISMATCH" if requested is not None and candidate is not None else
                         "UNKNOWN_MISSING_FIELD")

    req_components = _digest_map(_get(request, "Manifest"))
    id_components = _digest_map(identity.get("Manifest", {}))
    component_checks = {}
    for name in sorted(set(req_components) | set(id_components)):
        left, right = req_components.get(name), id_components.get(name)
        component_checks[name] = (
            "MATCH" if left is not None and left == right else
            "MISMATCH" if left is not None and right is not None else
            "UNKNOWN_MISSING_DIGEST"
        )

    known = [v for v in checks.values() if v != "UNKNOWN_MISSING_FIELD"]
    hard_mismatch = "MISMATCH" in known
    digest_mismatches = any(v == "MISMATCH" for v in component_checks.values())
    digest_matches = sum(v == "MATCH" for v in component_checks.values())
    return {
        "identity_index": index,
        "device_class": _norm(_get(info, "DeviceClass")),
        "variant": _norm(_get(info, "Variant")),
        "hardware_checks": checks,
        "component_digest_checks": component_checks,
        "component_digest_match_count": digest_matches,
        "candidate_status": (
            "PRODUCT_TYPE_UNSUPPORTED" if product_supported is False else
            "BUILD_VERSION_MISMATCH" if build_version_matches is False else
            "HARDWARE_MISMATCH" if hard_mismatch else
            "COMPONENT_DIGEST_MISMATCH" if digest_mismatches else
            "POSSIBLE_METADATA_MATCH" if known and digest_matches else
            "INDETERMINATE"
        ),
    }


def compare_request_to_manifest(request: dict, manifest: dict) -> dict:
    products = manifest.get("SupportedProductTypes", [])
    if not isinstance(products, list):
        products = []
    product_type = _norm(_get(request, "ProductType"))
    product_supported = product_type in [_norm(x) for x in products] if product_type else None

    identities = manifest.get("BuildIdentities", [])
    if not isinstance(identities, list):
        identities = []
    request_build = _norm(_get(request, "BuildVersion"))
    manifest_build = _norm(manifest.get("ProductBuildVersion"))
    build_version_matches = (
        request_build == manifest_build
        if request_build is not None and manifest_build is not None
        else None
    )
    rows = [
        _identity_report(request, identity, index, product_supported,
                         build_version_matches)
        for index, identity in enumerate(identities) if isinstance(identity, dict)
    ]
    return {
        "request_product_type": product_type,
        "manifest_product_version": _norm(manifest.get("ProductVersion")),
        "manifest_build_version": manifest_build,
        "product_type_supported": product_supported,
        "request_build_version": request_build,
        "build_version_matches": build_version_matches,
        "identity_candidates": rows,
        "interpretation": (
            "Metadata comparison only. A possible match does not establish signing, "
            "SEP/baseband compatibility, nonce validity, or restore authorization."
        ),
    }


def load_manifest(path: Path) -> dict:
    if path.suffix.lower() == ".ipsw":
        with zipfile.ZipFile(path) as archive:
            matches = [n for n in archive.namelist()
                       if Path(n).name.lower() == "buildmanifest.plist" and "/" not in n]
            if len(matches) != 1:
                raise ValueError("Expected exactly one root BuildManifest.plist in IPSW")
            info = archive.getinfo(matches[0])
            if info.file_size > MAX_MANIFEST_BYTES:
                raise ValueError("BuildManifest.plist exceeds the safety size limit")
            raw = archive.read(matches[0])
            if len(raw) != info.file_size:
                raise ValueError("BuildManifest size did not match ZIP metadata")
    else:
        if path.stat().st_size > MAX_MANIFEST_BYTES:
            raise ValueError("BuildManifest.plist exceeds the safety size limit")
        raw = path.read_bytes()
    value = plistlib.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("BuildManifest root must be a dictionary")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("request", type=Path, help="Captured TSS request plist or URL-encoded form body")
    parser.add_argument("ipsw_or_manifest", type=Path, help="Target IPSW or extracted BuildManifest.plist")
    args = parser.parse_args()
    try:
        request = decode_payload(args.request.read_bytes())
        manifest = load_manifest(args.ipsw_or_manifest)
        print(json.dumps(compare_request_to_manifest(request, manifest), indent=2))
    except Exception as exc:
        parser.exit(2, f"Comparison failed: {exc}\n")


if __name__ == "__main__":
    main()
