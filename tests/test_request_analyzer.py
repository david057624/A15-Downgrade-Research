import importlib.util
import plistlib
import unittest
from pathlib import Path
from urllib.parse import quote_from_bytes

MODULE_PATH = Path(__file__).parents[1] / "tss-lab" / "request_analyzer.py"
spec = importlib.util.spec_from_file_location("request_analyzer", MODULE_PATH)
analyzer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyzer)


class AnalyzerTests(unittest.TestCase):
    def test_xml_plist(self):
        raw = plistlib.dumps({"ApECID": 12345, "ApNonce": b"\x01\x02",
                              "ApChipID": 0x8020, "ProductVersion": "17.3.1"})
        parsed = analyzer.decode_payload(raw)
        summary = analyzer.safe_summary(parsed)
        self.assertIn("ECID", summary)
        self.assertIn("APNonce", summary)
        self.assertNotIn("12345", str(summary))

    def test_url_encoded_request_string(self):
        inner = plistlib.dumps({"ApECID": 123})
        body = ("REQUEST_STRING=" + quote_from_bytes(inner)).encode()
        parsed = analyzer.decode_payload(body)
        self.assertIn("ECID", analyzer.safe_summary(parsed))

    def test_blob_comparison(self):
        req = {"ApECID": 123, "ApNonce": b"\xaa"}
        blob = {"ApECID": 123, "ApNonce": b"\xaa"}
        self.assertEqual([x["result"] for x in analyzer.compare(req, blob)],
                         ["MATCH", "MATCH"])

    def test_url_encoded_binary_nonce_round_trip(self):
        nonce = bytes([0x00, 0x80, 0xaa, 0xff])
        inner = plistlib.dumps({"ApECID": 123, "ApNonce": nonce})
        body = ("REQUEST_STRING=" + quote_from_bytes(inner)).encode("ascii")
        parsed = analyzer.decode_payload(body)
        self.assertEqual(parsed["ApNonce"], nonce)

    def test_conflicting_duplicate_identity_values_are_ambiguous(self):
        req = {"ApECID": 123, "nested": {"ApECID": 456},
               "ApNonce": b"\xaa"}
        blob = {"ApECID": 123, "ApNonce": b"\xaa"}
        results = {item["field"]: item["result"]
                   for item in analyzer.compare(req, blob)}
        self.assertEqual(results["ECID"], "AMBIGUOUS_DUPLICATE_VALUES")
        self.assertEqual(results["APNonce"], "MATCH")


if __name__ == "__main__":
    unittest.main()
