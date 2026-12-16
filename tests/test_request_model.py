import importlib.util
import plistlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tss-lab"))
MODULE_PATH = ROOT / "tss-lab" / "request_model.py"
spec = importlib.util.spec_from_file_location("request_model", MODULE_PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RequestModelTests(unittest.TestCase):
    def test_matching_hardware_and_component_digest(self):
        request = {
            "ProductType": "iPhone14,4",
            "ApChipID": 33040,
            "ApBoardID": 16,
            "Manifest": {"iBSS": {"Digest": b"\x01\x02"}},
        }
        manifest = {
            "ProductVersion": "17.3.1",
            "ProductBuildVersion": "21D61",
            "SupportedProductTypes": ["iPhone14,4"],
            "BuildIdentities": [{
                "Info": {"DeviceClass": "d16ap", "ApChipID": 33040, "ApBoardID": 16},
                "Manifest": {"iBSS": {"Digest": b"\x01\x02"}},
            }],
        }
        report = module.compare_request_to_manifest(request, manifest)
        self.assertTrue(report["product_type_supported"])
        candidate = report["identity_candidates"][0]
        self.assertEqual(candidate["candidate_status"], "POSSIBLE_METADATA_MATCH")
        self.assertEqual(candidate["component_digest_checks"]["iBSS"], "MATCH")

    def test_hardware_mismatch(self):
        request = {"ApChipID": 1, "ApBoardID": 16}
        manifest = {"BuildIdentities": [{
            "Info": {"ApChipID": 2, "ApBoardID": 16}, "Manifest": {}
        }]}
        report = module.compare_request_to_manifest(request, manifest)
        self.assertEqual(report["identity_candidates"][0]["candidate_status"], "HARDWARE_MISMATCH")

    def test_missing_fields_are_indeterminate(self):
        report = module.compare_request_to_manifest({}, {"BuildIdentities": [{"Info": {}, "Manifest": {}}]})
        self.assertEqual(report["identity_candidates"][0]["candidate_status"], "INDETERMINATE")

    def test_unsupported_product_type_blocks_possible_match(self):
        request = {"ProductType": "iPhone14,4", "ApChipID": 33040,
                   "ApBoardID": 16, "Manifest": {"iBSS": {"Digest": b"\x01"}}}
        manifest = {"SupportedProductTypes": ["iPhone14,5"], "BuildIdentities": [{
            "Info": {"ApChipID": 33040, "ApBoardID": 16},
            "Manifest": {"iBSS": {"Digest": b"\x01"}}
        }]}
        report = module.compare_request_to_manifest(request, manifest)
        self.assertEqual(report["identity_candidates"][0]["candidate_status"],
                         "PRODUCT_TYPE_UNSUPPORTED")

    def test_build_version_mismatch_is_reported(self):
        request = {"BuildVersion": "21D62", "ApChipID": 1, "ApBoardID": 2}
        manifest = {"ProductBuildVersion": "21D61", "BuildIdentities": [{
            "Info": {"ApChipID": 1, "ApBoardID": 2}, "Manifest": {}
        }]}
        report = module.compare_request_to_manifest(request, manifest)
        self.assertFalse(report["build_version_matches"])
        self.assertEqual(report["identity_candidates"][0]["candidate_status"],
                         "BUILD_VERSION_MISMATCH")

    def test_conflicting_normalized_aliases_fail_closed(self):
        request = {"ApChipID": 1, "ap_chip_id": 2}
        manifest = {"BuildIdentities": [{"Info": {}, "Manifest": {}}]}
        with self.assertRaises(ValueError):
            module.compare_request_to_manifest(request, manifest)

    def test_oversized_manifest_file_is_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "BuildManifest.plist"
            path.write_bytes(b"x" * (module.MAX_MANIFEST_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "safety size limit"):
                module.load_manifest(path)


if __name__ == "__main__":
    unittest.main()
