import importlib.util
import json
import plistlib
import sys
import threading
from pathlib import Path
import unittest
from urllib.parse import quote_from_bytes
from urllib.request import Request, urlopen

MODULE_PATH = Path(__file__).parents[1] / "tss-lab" / "server.py"
sys.path.insert(0, str(MODULE_PATH.parent))
spec = importlib.util.spec_from_file_location("tss_server", MODULE_PATH)
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


class TssServerParsingTests(unittest.TestCase):
    def test_direct_plist_redacts_identifiers(self):
        raw = plistlib.dumps({"ApECID": 123456, "ApNonce": b"secret",
                              "ProductVersion": "17.3.1"})
        result = server.describe_payload(raw)
        self.assertEqual(result["format"], "plist")
        self.assertEqual(result["payload"]["ApECID"], "<redacted>")
        self.assertEqual(result["payload"]["ApNonce"], "<redacted>")
        self.assertEqual(result["payload"]["ProductVersion"], "17.3.1")
        self.assertNotIn("123456", str(result))

    def test_urlencoded_request_string(self):
        inner = plistlib.dumps({"ApECID": 123456, "ApChipID": 0x8020})
        raw = ("REQUEST_STRING=" + quote_from_bytes(inner)).encode("ascii")
        result = server.describe_payload(raw)
        self.assertEqual(result["format"], "urlencoded-form")
        self.assertEqual(result["request_string_format"], "plist")
        self.assertEqual(result["payload"]["ApECID"], "<redacted>")
        self.assertEqual(result["payload"]["ApChipID"], 0x8020)

    def test_opaque_body_does_not_log_preview(self):
        result = server.describe_payload(b"private-device-data")
        self.assertEqual(result["format"], "opaque")
        self.assertNotIn("preview", result)
        self.assertNotIn("private-device-data", str(result))

    def test_nested_sensitive_values_are_redacted(self):
        result = server.scrub({"outer": [{"UniqueChipID": "abc"}]})
        self.assertEqual(result["outer"][0]["UniqueChipID"], "<redacted>")

    def test_alternate_nonce_spellings_are_redacted(self):
        result = server.scrub({"Ap,Nonce": "secret", "ap_nonce": "secret2"})
        self.assertEqual(result["Ap,Nonce"], "<redacted>")
        self.assertEqual(result["ap_nonce"], "<redacted>")

    def test_duplicate_form_parameters_are_rejected(self):
        raw = b"REQUEST_STRING=one&REQUEST_STRING=two"
        with self.assertRaises(ValueError):
            server.describe_payload(raw)

    def test_malformed_form_escape_is_rejected(self):
        with self.assertRaises(ValueError):
            server.describe_payload(b"REQUEST_STRING=%Q1")

    def test_multiple_payload_parameter_spellings_are_rejected(self):
        with self.assertRaises(ValueError):
            server.describe_payload(b"REQUEST_STRING=one&request_string=two")

    def test_http_post_returns_analysis_only_response(self):
        httpd = server.ThreadingHTTPServer((server.HOST, 0), server.Handler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://{server.HOST}:{httpd.server_address[1]}/tss"
            request = Request(
                url,
                data=b"not-a-plist-or-json",
                headers={"Content-Type": "application/octet-stream"},
                method="POST",
            )
            with urlopen(request, timeout=3) as response:
                self.assertEqual(response.status, 200)
                payload = json.loads(response.read().decode("utf-8"))
            self.assertEqual(payload["mode"], "ANALYSIS_ONLY")
            self.assertIsNone(payload["ticket"])
            self.assertFalse(payload["restore_authorized"])
            self.assertEqual(payload["analysis"]["input_format"], "opaque")
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
