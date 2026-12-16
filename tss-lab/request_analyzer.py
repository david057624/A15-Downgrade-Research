#!/usr/bin/env python3
"""Offline TSS request / SHSH2 metadata analyzer. Never contacts Apple or restores."""
from __future__ import annotations

import argparse
import json
import plistlib
from pathlib import Path
import re
from urllib.parse import parse_qs


MAX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_BLOB_BYTES = 16 * 1024 * 1024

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
        form_text = raw.decode("ascii", errors="strict")
        if re.search(r"%(?![0-9A-Fa-f]{2})", form_text):
            raise ValueError("Malformed percent-escape in form body")
        form = parse_qs(
            form_text,
            keep_blank_values=True,
            encoding="latin-1",
            errors="strict",
            max_num_fields=256,
        )
        request_keys = [key for key in ("REQUEST_STRING", "request", "plist")
                        if key in form]
        if len(request_keys) > 1:
            raise ValueError("Multiple request payload parameter names are ambiguous")
        for key in request_keys:
            values = form[key]
            if len(values) > 1:
                raise ValueError(f"Multiple {key} parameters are ambiguous")
            if values:
                candidates.insert(0, values[0].encode("latin-1"))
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

    comparisons = (
        (("apecid",), "ECID"),
        (("apnonce", "ap,nonce"), "APNonce"),
    )
    for aliases, label in comparisons:
        req_values = [value for key in aliases for value in req.get(key, [])]
        saved_values = [value for key in aliases for value in saved.get(key, [])]
        if not req_values or not saved_values:
            result = "UNKNOWN_MISSING_FIELD"
        elif len(set(req_values)) > 1 or len(set(saved_values)) > 1:
            result = "AMBIGUOUS_DUPLICATE_VALUES"
        elif req_values[0] == saved_values[0]:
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
        if args.request.stat().st_size > MAX_REQUEST_BYTES:
            raise ValueError("Request file exceeds the safety size limit")
        request = decode_payload(args.request.read_bytes())

        report = {
            "request": safe_summary(request),
            "note": "Values are redacted; presence only.",
        }

        if args.blob:
            if args.blob.stat().st_size > MAX_BLOB_BYTES:
                raise ValueError("SHSH2 file exceeds the safety size limit")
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