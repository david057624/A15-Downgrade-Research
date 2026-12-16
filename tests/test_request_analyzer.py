import plistlib
import unittest

from tss_lab_request_analyzer import decode_payload, safe_summary, compare


class AnalyzerTests(unittest.TestCase):
    def test_xml_plist(self):
        raw = plistlib.dumps({"ApECID": 12345, "ApNonce": b"\x01\x02",
                              "ApChipID": 0x8020, "ProductVersion": "17.3.1"})
        parsed = decode_payload(raw)
        summary = safe_summary(parsed)
        self.assertIn("ECID", summary)
        self.assertIn("APNonce", summary)
        self.assertNotIn("12345", str(summary))

    def test_url_encoded_request_string(self):
        inner = plistlib.dumps({"ApECID": 123})
        body = b"REQUEST_STRING=" + __import__("urllib.parse").parse.quote_from_bytes(inner).encode()
        parsed = decode_payload(body)
        self.assertIn("apecid", safe_summary(parsed))

    def test_blob_comparison(self):
        req = {"ApECID": 123, "ApNonce": b"\xaa"}
        blob = {"ApECID": 123, "ApNonce": b"\xaa"}
        self.assertEqual([x["result"] for x in compare(req, blob)], ["MATCH", "MATCH"])


if __name__ == "__main__":
    unittest.main()
