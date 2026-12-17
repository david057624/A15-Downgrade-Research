import importlib.util
from pathlib import Path
import unittest

MODULE_PATH = Path(__file__).parents[1] / "tss-lab" / "response_builder.py"
spec = importlib.util.spec_from_file_location("response_builder", MODULE_PATH)
response_builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(response_builder)


class AnalysisResponseTests(unittest.TestCase):
    def test_plist_response_is_explicitly_non_authoritative(self):
        result = response_builder.build_analysis_response({"format": "plist"})
        self.assertEqual(result["mode"], "ANALYSIS_ONLY")
        self.assertEqual(result["status"], "RECEIVED_FOR_ANALYSIS")
        self.assertIsNone(result["authorization"])
        self.assertIsNone(result["ticket"])
        self.assertIs(result["restore_authorized"], False)
        self.assertTrue(result["analysis"]["payload_parsed"])

    def test_form_response_reports_only_safe_format_metadata(self):
        result = response_builder.build_analysis_response({
            "format": "urlencoded-form",
            "request_string_format": "plist",
            "request_string_length": 128,
            "payload": {"ApECID": "<redacted>", "unexpected": "private-value"},
        })
        self.assertEqual(result["analysis"]["input_format"], "urlencoded-form")
        self.assertEqual(result["analysis"]["inner_payload_format"], "plist")
        self.assertEqual(result["analysis"]["opaque_or_inner_payload_length"], 128)
        self.assertNotIn("payload", result)
        self.assertNotIn("private-value", str(result))
        self.assertNotIn("ApECID", str(result))

    def test_opaque_response_does_not_reflect_body_or_preview(self):
        result = response_builder.build_analysis_response({
            "format": "opaque",
            "length": 12,
            "preview": "private-device-data",
        })
        self.assertFalse(result["analysis"]["payload_parsed"])
        self.assertNotIn("preview", str(result))
        self.assertNotIn("private-device-data", str(result))

    def test_unknown_format_is_normalized(self):
        result = response_builder.build_analysis_response({"format": "attacker-value"})
        self.assertEqual(result["analysis"]["input_format"], "unknown")

    def test_invalid_summary_type_is_rejected(self):
        with self.assertRaises(TypeError):
            response_builder.build_analysis_response([])

    def test_boolean_length_is_not_accepted_as_integer(self):
        result = response_builder.build_analysis_response({
            "format": "opaque",
            "length": True,
        })
        self.assertNotIn("opaque_or_inner_payload_length", result["analysis"])


if __name__ == "__main__":
    unittest.main()
