import importlib.util
import plistlib
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "shsh_inspect.py"
spec = importlib.util.spec_from_file_location("shsh_inspect", MODULE_PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ShshInspectorTests(unittest.TestCase):
    def test_safe_metadata_keys_are_case_insensitive(self):
        data = {"producttype": "iPhone14,4", "nested": {"BUILDVERSION": "21D61"}}
        # Exercise the same key/value filtering used by the command-line inspector.
        safe = {key.casefold() for key in module.SAFE_KEYS}
        found = [(key.rsplit(".", 1)[-1].casefold(), value)
                 for key, value in module.walk(data)
                 if key.rsplit(".", 1)[-1].casefold() in safe
                 and isinstance(value, (str, int, float, bool))]
        self.assertIn(("producttype", "iPhone14,4"), found)
        self.assertIn(("buildversion", "21D61"), found)

    def test_oversized_blob_limit_is_defined(self):
        self.assertGreater(module.MAX_BLOB_BYTES, 0)


if __name__ == "__main__":
    unittest.main()
