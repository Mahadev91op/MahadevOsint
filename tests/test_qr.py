import unittest
import tempfile
from pathlib import Path
from mahadevosint.core.qr_tools import generate_qr_code, make_vcard_data

class TestQRModule(unittest.TestCase):
    def test_generate_png_qr(self):
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            temp_path = Path(f.name)
            
        try:
            res = generate_qr_code("https://google.com", temp_path, "png")
            self.assertTrue(res["success"])
            self.assertTrue(temp_path.exists())
            self.assertGreater(temp_path.stat().st_size, 0)
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def test_generate_svg_qr(self):
        with tempfile.NamedTemporaryFile(suffix=".svg", delete=False) as f:
            temp_path = Path(f.name)
            
        try:
            res = generate_qr_code("MahadevOSINT", temp_path, "svg")
            self.assertTrue(res["success"])
            self.assertTrue(temp_path.exists())
            self.assertGreater(temp_path.stat().st_size, 0)
            
            with open(temp_path, "r", encoding="utf-8") as f:
                content = f.read()
                self.assertIn("svg", content)
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def test_make_vcard_data(self):
        vcard = make_vcard_data(
            first_name="Alice",
            last_name="Smith",
            phone="+15551234567",
            email="alice@example.com",
            org="Security Corp",
            title="Analyst",
            url="https://example.com"
        )
        self.assertIn("BEGIN:VCARD", vcard)
        self.assertIn("VERSION:3.0", vcard)
        self.assertIn("FN:Alice Smith", vcard)
        self.assertIn("TEL;TYPE=CELL,VOICE:+15551234567", vcard)
        self.assertIn("EMAIL;TYPE=PREF,INTERNET:alice@example.com", vcard)
        self.assertIn("ORG:Security Corp", vcard)
        self.assertIn("TITLE:Analyst", vcard)
        self.assertIn("URL:https://example.com", vcard)
        self.assertIn("END:VCARD", vcard)
