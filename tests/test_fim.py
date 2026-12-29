import tempfile
import unittest
from pathlib import Path

from fim_checker import compare_against_manifest, write_manifest


class TestFimChecker(unittest.TestCase):
    def test_detects_ok_modified_added_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "configs"
            root.mkdir()
            (root / "unchanged.conf").write_text("mode=prod\n", encoding="utf-8")
            (root / "edited.conf").write_text("port=443\n", encoding="utf-8")
            (root / "removed.conf").write_text("legacy=true\n", encoding="utf-8")

            manifest = Path(tmp) / "baseline.json"
            count = write_manifest(root, manifest, ignore_names=set())
            self.assertEqual(count, 3)

            (root / "edited.conf").write_text("port=8443\n", encoding="utf-8")
            (root / "removed.conf").unlink()
            (root / "new_script.sh").write_text("echo hi\n", encoding="utf-8")

            findings = compare_against_manifest(root, manifest, ignore_names=set())
            by_path = {row["path"]: row["status"] for row in findings}

            self.assertEqual(by_path["unchanged.conf"], "OK")
            self.assertEqual(by_path["edited.conf"], "MODIFIED")
            self.assertEqual(by_path["removed.conf"], "MISSING")
            self.assertEqual(by_path["new_script.sh"], "ADDED")


if __name__ == "__main__":
    unittest.main()
