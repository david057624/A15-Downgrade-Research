#!/usr/bin/env python3
"""Local-only TSS protocol lab. This is NOT Apple's TSS and cannot sign firmware.

The server binds exclusively to 127.0.0.1, accepts test requests, parses plist
payloads where possible, redacts sensitive identifiers, and returns an
explicitly non-authoritative lab response. It does not proxy Apple, redirect
devices, or create restore tickets.
"""
from __future__ import annotations

import argparse
import json
import plistlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

HOST = "127.0.0.1"
SENSITIVE = {"ecid", "apnonce", "nonce", "generator", "serialnumber", "serial", "udid"}

def scrub(value, key=""):
    if key.lower() in SENSITIVE:
        return "<redacted>"
    if isinstance(value, dict):
        return {str(k): scrub(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    return value

def describe_payload(raw: bytes) -> dict:
    try:
        obj = plistlib.loads(raw)
        if isinstance(obj, dict):
            return {"format": "plist", "payload": scrub(obj)}
        return {"format": "plist", "top_level_type": type(obj).__name__}
    except Exception:
        try:
            obj = json.loads(raw.decode("utf-8"))
            return {"format": "json", "payload": scrub(obj)}
        except Exception:
            return {"format": "opaque", "length": len(raw),
                    "preview": raw[:96].hex()}

class Handler(BaseHTTPRequestHandler):
    server_version = "A15-TSS-Lab/0.1"

    def send_json(self, status, obj):
        data = json.dumps(obj, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlparse(self.path).path == "/health":
            self.send_json(200, {"status": "running", "mode": "LOCAL_TEST_ONLY",
                                 "apple_tss": False, "can_sign_firmware": False})
        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        if urlparse(self.path).path not in ("/tss", "/"):
            self.send_json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > 2_000_000:
            self.send_json(413, {"error": "payload too large"})
            return
        raw = self.rfile.read(length)
        print(json.dumps({"event": "request", **describe_payload(raw)}), flush=True)
        # Deliberately not a valid Apple authorization ticket.
        self.send_json(200, {
            "lab": "A15-TSS-Lab",
            "status": "RECEIVED_FOR_ANALYSIS",
            "authorization": None,
            "ticket": None,
            "message": "TEST ONLY: no Apple signature or restore authorization was generated."
        })

    def log_message(self, fmt, *args):
        print("http:", fmt % args)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    server = ThreadingHTTPServer((HOST, args.port), Handler)
    print(f"A15 TSS lab listening at http://{HOST}:{args.port}")
    print("LOCALHOST ONLY. Not Apple's TSS. Does not sign or authorize restores.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
