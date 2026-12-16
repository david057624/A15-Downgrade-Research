import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path
import importlib.util

MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "ipsw_manifest.py"
spec = importlib.util.spec_from_file_location("ipsw_manifest", MODULE_PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class IpswManifestTests(unittest.TestCase):
    def sample_manifest(self):
        return {
            "ProductVersion": "17.3.1",
            "ProductBuildVersion": "21D61",
            "SupportedProductTypes": ["iPhone14,4"],
            "BuildIdentities": [{
                "Info": {
                    "DeviceClass": "D17AP",
                    "Variant": "Customer Erase Install (IPSW)",
                    "RestoreBehavior": "Erase",
                    "ApChipID": 33040,
                    "ApBoardID": 16,
                },
                "Manifest": {
                    "SEP": {},
                    "BasebandFirmware": {},
                    "RestoreRamDisk": {},
                    "KernelCache": {},
                },
            }],
        }

    def test_inspect_manifest(self):
        data = plistlib.dumps(self.sample_manifest())
        report = module.inspect_manifest(data, "iPhone14,4")
        self.assertEqual(report["product_version"], "17.3.1")
        self.assertEqual(report["build_version"], "21D61")
        self.assertTrue(report["product_filter_supported"])
        self.assertIn("SEP", report["build_identities"][0]["manifest_components"])

    def test_inspect_ipsw_without_extracting(self):
        data = plistlib.dumps(self.sample_manifest())
        with tempfile.TemporaryDirectory() as tmp:
            ipsw = Path(tmp) / "test.ipsw"
            with zipfile.ZipFile(ipsw, "w") as archive:
                archive.writestr("BuildManifest.plist", data)
                archive.writestr("large-firmware-placeholder.bin", b"x" * 1024)
            report = module.inspect_ipsw(str(ipsw), "iPhone14,4")
            self.assertEqual(report["manifest_path"], "BuildManifest.plist")
            self.assertEqual(report["product_filter_supported"], True)

    def test_missing_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            ipsw = Path(tmp) / "empty.ipsw"
            with zipfile.ZipFile(ipsw, "w") as archive:
                archive.writestr("other.txt", "nothing")
            with self.assertRaises(FileNotFoundError):
                module.inspect_ipsw(str(ipsw))

    def test_product_filter_is_case_insensitive(self):
        report = module.inspect_manifest(plistlib.dumps(self.sample_manifest()),
                                         "iphone14,4")
        self.assertTrue(report["product_filter_supported"])

    def test_boolean_metadata_is_not_reported_as_integer(self):
        manifest = self.sample_manifest()
        manifest["BuildIdentities"][0]["Info"]["ApChipID"] = True
        report = module.inspect_manifest(plistlib.dumps(manifest))
        self.assertIsNone(report["build_identities"][0]["ap_chip_id"])

    def test_oversized_manifest_is_rejected_before_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            ipsw = Path(tmp) / "oversized.ipsw"
            with zipfile.ZipFile(ipsw, "w") as archive:
                archive.writestr("BuildManifest.plist",
                                 b"x" * (module.MAX_MANIFEST_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "safety limit"):
                module.inspect_ipsw(str(ipsw))


if __name__ == "__main__":
    unittest.main()
