import unittest
import tempfile
from pathlib import Path
from mahadevosint.core.hash_tools import calculate_text_hashes, calculate_file_hashes, verify_hash, compare_hashes

class TestHashModule(unittest.TestCase):
    def test_calculate_text_hashes(self):
        hashes = calculate_text_hashes("hello")
        self.assertEqual(hashes["md5"], "5d41402abc4b2a76b9719d911017c592")
        self.assertEqual(hashes["sha256"], "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")

    def test_calculate_file_hashes(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"file content")
            temp_path = Path(f.name)

        try:
            hashes = calculate_file_hashes(temp_path)
            self.assertEqual(hashes["md5"], "d10b4c3ff123b26dc068d43a8bef2d23")
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def test_verify_hash_success(self):
        res = verify_hash("hello", "5d41402abc4b2a76b9719d911017c592")
        self.assertTrue(res["success"])
        self.assertTrue(res["matches"])
        self.assertEqual(res["hash_type"], "md5")

        res = verify_hash("hello", "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        self.assertTrue(res["success"])
        self.assertTrue(res["matches"])
        self.assertEqual(res["hash_type"], "sha256")

    def test_verify_hash_mismatch(self):
        res = verify_hash("hello", "00000000000000000000000000000000")
        self.assertTrue(res["success"])
        self.assertFalse(res["matches"])

    def test_compare_hashes(self):
        res = compare_hashes("5d41402abc4b2a76b9719d911017c592", "5D41402ABC4B2A76B9719D911017C592")
        self.assertTrue(res["matches"])
        
        res = compare_hashes("5d41402abc4b2a76b9719d911017c592", "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        self.assertFalse(res["matches"])
