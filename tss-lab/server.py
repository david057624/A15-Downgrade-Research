#!/usr/bin/env python3
"""Local-only TSS protocol lab.

Accepts and safely summarises TSS-shaped requests for protocol research. It is
NOT Apple's TSS, does not proxy Apple, and cannot create Apple's cryptographic
restore authorisation or personalised tickets. It binds only to 127.0.0.1 and
always returns an explicitly non-authoritative response. Never use it as a
restore endpoint for a real device.
"""
from __future__ import annotations

import argparse
import json
import plistlib
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
MAX_BODY = 2_000_000
SENSITIVE = {
    "ecid", "apecid", "apnonce", "nonce", "generator",
    "serialnumber", "serial", "udid", "uniquechipid",
    "ap,nonce",
}


def _normal_key(key):
    return str(key).strip().lower().replace("_", "").replace("-", "")


def scrub(value, key=""):
    """Return a JSON-safe structure with device identifiers redacted."""
    if _normal_key(key) in SENSITIVE:
        return "<redacted>"
    if isinstance(value, dict):
        return {str(k): scrub(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v) for v in value]
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return f"<{type(value).__name__}>"


def _decode_plist_or_json(raw: bytes):
    try:
        return plistlib.loads(raw), "plist"
    except (plistlib.InvalidFileException, ValueError, TypeError):
        pass
    try:
        return json.loads(raw.decode("utf-8")), "json"
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, None


def describe_payload(raw: bytes) -> dict:
    """Parse plist, JSON, or URL-encoded REQUEST_STRING form bodies.

    Raw bodies and opaque previews are never logged because they may contain
    ECIDs, nonces, serials, or other identifying material.
    """
    obj, fmt = _decode_plist_or_json(raw)
    if fmt:
        return {"format": fmt, "payload": scrub(obj)}

    try:
        form_text = raw.decode("ascii")
        if re.search(r"%(?![0-9A-Fa-f]{2})", form_text):
            raise ValueError("Malformed percent-escape in form body")
        form = parse_qs(
            form_text, keep_blank_values=True, encoding="latin-1",
            max_num_fields=256,
        )
    except UnicodeDecodeError:
        form = {}

    request_keys = [key for key in ("REQUEST_STRING", "request_string")
                    if key in form]
    if len(request_keys) > 1:
        raise ValueError("Multiple REQUEST_STRING parameter spellings are ambiguous")
    request_values = form.get(request_keys[0], []) if request_keys else []
    if len(request_values or []) > 1:
        raise ValueError("Multiple REQUEST_STRING parameters are ambiguous")
    if request_values:
        inner = request_values[0].encode("latin-1", errors="replace")
        obj, inner_fmt = _decode_plist_or_json(inner)
        if inner_fmt:
            return {
                "format": "urlencoded-form",
                "request_string_format": inner_fmt,
                "payload": scrub(obj),
            }
        return {
            "format": "urlencoded-form",
            "request_string_format": "unparsed",
            "request_string_length": len(inner),
        }

    return {"format": "opaque", "length": len(raw),
            "note": "body omitted; may contain sensitive identifiers"}


class Handler(BaseHTTPRequestHandler):
    server_version = "A15-TSS-Lab/0.2"

    def send_json(self, status, obj):
        data = json.dumps(obj, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlparse(self.path).path == "/health":
            self.send_json(200, {
                "status": "running",
                "mode": "LOCAL_TEST_ONLY",
                "protocol_analysis": True,
                "apple_tss": False,
                "can_sign_firmware": False,
                "can_authorize_restore": False,
                "safe_for_device_restore": False,
            })
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path not in ("/tss", "/"):
            self.send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_json(400, {"error": "invalid Content-Length"})
            return
        if length < 0:
            self.send_json(400, {"error": "invalid Content-Length"})
            return
        if length > MAX_BODY:
            self.send_json(413, {"error": "payload too large"})
            return

        raw = self.rfile.read(length)
        if len(raw) != length:
            self.send_json(400, {"error": "incomplete request body"})
            return
        try:
            summary = describe_payload(raw)
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
            return
        print(json.dumps({"event": "request", **summary}), flush=True)
        self.send_json(200, {
            "lab": "A15-TSS-Lab",
            "mode": "ANALYSIS_ONLY",
            "status": "RECEIVED_FOR_ANALYSIS",
            "authorization": None,
            "ticket": None,
            "restore_authorized": False,
            "message": (
                "Analysis only: no Apple signature or restore authorization "
                "was generated. Do not use this endpoint for a device restore."
            ),
        })

    def log_message(self, fmt, *args):
        # Never log the raw request target: query strings may contain identifiers.
        request_line = args[0] if args else ""
        parts = request_line.split()
        if len(parts) >= 2:
            safe_line = f"{parts[0]} {urlparse(parts[1]).path} {parts[2] if len(parts) > 2 else ''}".strip()
            print("http:", safe_line)
        else:
            print("http: request")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    server = ThreadingHTTPServer((HOST, args.port), Handler)
    print(f"A15 TSS lab listening at http://{HOST}:{args.port}")
    print("LOCALHOST ONLY. ANALYSIS ONLY. NOT VALID FOR DEVICE RESTORES.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
