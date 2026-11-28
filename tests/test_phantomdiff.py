import tempfile
import unittest
from pathlib import Path
from phantomdiff import scan_file

class TestPhantomDiff(unittest.TestCase):
    def test_clean_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "clean.txt"
            p.write_text("hello world\n", encoding="utf-8")
            result = scan_file(p)
            self.assertEqual(len(result["findings"]), 0)

    def test_detects_zero_width_and_homoglyph(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dirty.txt"
            # \u200b = zero width space, \u0430 = Cyrillic 'a'
            p.write_text("user\u200bname = \u0430dmin\n", encoding="utf-8")
            result = scan_file(p)
            self.assertEqual(len(result["findings"]), 2)

    def test_fix_mode_removes_invisible_chars(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fixme.txt"
            p.write_text("id\u200b,name\r\n1,test\n", encoding="utf-8")
            result = scan_file(p, fix=True)
            self.assertTrue(result["fixed"])
            self.assertEqual(p.read_text(encoding="utf-8"), "id,name\n1,test\n")
            self.assertTrue((Path(tmp) / "fixme.txt.bak").exists())

if __name__ == "__main__":
    unittest.main()
