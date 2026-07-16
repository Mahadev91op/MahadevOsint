import unittest
import tempfile
import math
from pathlib import Path
from mahadevosint.core.file_analysis import analyze_file, calculate_shannon_entropy, detect_file_type_by_magic

class TestFileModule(unittest.TestCase):
    def test_entropy_zero(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"\x00\x00\x00\x00\x00")
            temp_path = Path(f.name)
        try:
            self.assertEqual(calculate_shannon_entropy(temp_path), 0.0)
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def test_entropy_high(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(bytes(range(256)))
            temp_path = Path(f.name)
        try:
            entropy = calculate_shannon_entropy(temp_path)
            self.assertAlmostEqual(entropy, 8.0, places=2)
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def test_magic_bytes_detection(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"\xff\xd8\xff\xe0\x00\x10JFIF")
            temp_path = Path(f.name)
        try:
            self.assertEqual(detect_file_type_by_magic(temp_path), "JPEG Image")
        finally:
            if temp_path.exists():
                temp_path.unlink()

        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
            temp_path = Path(f.name)
        try:
            self.assertEqual(detect_file_type_by_magic(temp_path), "PNG Image")
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def test_analyze_file_not_found(self):
        res = analyze_file("non-existent-file.xyz")
        self.assertFalse(res["success"])
        self.assertEqual(res["error"], "File does not exist")
