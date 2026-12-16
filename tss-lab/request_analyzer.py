#!/usr/bin/env python3
"""Offline TSS request / SHSH2 metadata analyzer. Never contacts Apple or restores."""
from __future__ import annotations

import argparse
import json
import plistlib
from pathlib import Path
from urllib.parse import parse_qs


IDENTITY_KEYS = frozenset({
    "apecid",
    "apnonce",
    "ap,nonce",
    "apchipid",
    "apboardid",
    "producttype",
    "productversion",
    "buildversion",
    "uniquebuildid",
})


def decode_payload(raw: bytes) -> dict:
    """Accept raw XML/binary plists or URL-encoded REQUEST_STRING forms."""
    candidates = [raw]

    try:
        form = parse_qs(
            raw.decode("ascii", errors="strict"),
            keep_blank_values=True,
            encoding="latin-1",
            errors="strict",
        )
        for key in ("REQUEST_STRING", "request", "plist"):
            if key in form:
                candidates.insert(0, form[key][0].encode("latin-1"))
    except (UnicodeDecodeError, UnicodeEncodeError):
        pass

    for candidate in candidates:
        try:
            value = plistlib.loads(candidate)
            if isinstance(value, dict):
                return value
        except Exception:
            continue

    raise ValueError("Payload is not a recognised XML or binary plist")


def norm_key(key: object) -> str:
    """Normalize key spelling."""
    return str(key).strip().lower().replace("_", "").replace("-", "")


def walk(obj: object, path: str = ""):
    """Yield dictionary entries, including entries nested in lists."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            current = f"{path}.{key}" if path else str(key)
            yield str(key), value, current
            yield from walk(value, current)

    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            yield from walk(value, f"{path}[{index}]")


def scalar_text(value: object) -> str | None:
    if isinstance(value, bytes):
        return value.hex()

    if isinstance(value, (str, int, float, bool)):
        return str(value)

    return None


def collect(obj: object) -> dict[str, list[str]]:
    found = {}

    for key, value, _path in walk(obj):
        normalized = norm_key(key)

        if normalized in IDENTITY_KEYS:
            text = scalar_text(value)

            if text is not None:
                found.setdefault(normalized, []).append(text.lower())

    return found


def safe_summary(obj: object) -> dict:
    """Report presence only; never expose device-unique values."""
    fields = collect(obj)

    labels = {
        "apecid": "ECID",
        "apnonce": "APNonce",
        "ap,nonce": "APNonce (alternate key)",
        "apchipid": "AP chip ID",
        "apboardid": "AP board ID",
        "producttype": "ProductType",
        "productversion": "ProductVersion",
        "buildversion": "BuildVersion",
        "uniquebuildid": "UniqueBuildID",
    }

    return {
        labels.get(key, key): {
            "present": True,
            "occurrences": len(values),
        }
        for key, values in sorted(fields.items())
    }


def compare(request: dict, blob: dict) -> list[dict[str, str]]:
    """Compare metadata; matching fields do not validate a restore."""
    req = collect(request)
    saved = collect(blob)

    checks = []

    for key, label in (
        ("apecid", "ECID"),
        ("apnonce", "APNonce"),
    ):
        if key not in req or key not in saved:
            result = "UNKNOWN_MISSING_FIELD"
        elif len(set(req[key])) > 1 or len(set(saved[key])) > 1:
            result = "AMBIGUOUS_DUPLICATE_VALUES"
        elif req[key][0] == saved[key][0]:
            result = "MATCH"
        else:
            result = "MISMATCH"

        checks.append({
            "field": label,
            "result": result,
        })

    return checks


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument(
        "request",
        type=Path,
        help="Captured TSS request plist or URL-encoded form body",
    )

    parser.add_argument(
        "--blob",
        type=Path,
        help="Optional local SHSH2/plist to compare",
    )

    args = parser.parse_args()

    try:
        request = decode_payload(args.request.read_bytes())

        report = {
            "request": safe_summary(request),
            "note": "Values are redacted; presence only.",
        }

        if args.blob:
            blob = plistlib.loads(args.blob.read_bytes())

            if not isinstance(blob, dict):
                raise ValueError(
                    "SHSH2 top-level object must be a dictionary"
                )

            report["blob"] = safe_summary(blob)
            report["comparisons"] = compare(request, blob)

            report["note"] += (
                " A metadata match is necessary but not sufficient "
                "for a restore."
            )

        print(json.dumps(report, indent=2))

    except Exception as exc:
        parser.exit(2, f"Analysis failed: {exc}\n")


if __name__ == "__main__":
    main()