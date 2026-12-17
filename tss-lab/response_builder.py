#!/usr/bin/env python3
"""Build deterministic, explicitly non-authoritative TSS lab responses.

This module never creates tickets, signatures, or restore authorization. It
returns only a small summary of the received input and deliberately does not
reflect parsed payload fields or device identifiers back to the caller.
"""
from __future__ import annotations

from typing import Any

_ALLOWED_FORMATS = frozenset({"plist", "json", "urlencoded-form", "opaque"})
_ALLOWED_INNER_FORMATS = frozenset({"plist", "json", "unparsed"})


def _safe_length(value: Any) -> int | None:
    # bool is a subclass of int, so reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def build_analysis_response(summary: dict[str, Any]) -> dict[str, Any]:
    """Return a stable analysis-only response from describe_payload() output.

    The function intentionally does not copy the parsed payload into the
    response. This prevents identifiers or unexpected request fields from
    being reflected to clients, even if upstream redaction changes later.
    """
    if not isinstance(summary, dict):
        raise TypeError("summary must be a dictionary")

    input_format = summary.get("format")
    if input_format not in _ALLOWED_FORMATS:
        input_format = "unknown"

    inner_format = summary.get("request_string_format")
    if inner_format not in _ALLOWED_INNER_FORMATS:
        inner_format = None

    length = _safe_length(summary.get("request_string_length"))
    if length is None:
        length = _safe_length(summary.get("length"))

    analysis = {
        "input_format": input_format,
        "payload_parsed": input_format in {"plist", "json"}
        or inner_format in {"plist", "json"},
    }
    if input_format == "urlencoded-form":
        analysis["inner_payload_format"] = inner_format or "unknown"
    if length is not None:
        analysis["opaque_or_inner_payload_length"] = length

    return {
        "lab": "A15-TSS-Lab",
        "schema_version": 1,
        "mode": "ANALYSIS_ONLY",
        "status": "RECEIVED_FOR_ANALYSIS",
        "authorization": None,
        "ticket": None,
        "restore_authorized": False,
        "analysis": analysis,
        "message": (
            "Analysis only: no Apple signature or restore authorization "
            "was generated. Do not use this endpoint for a device restore."
        ),
    }
