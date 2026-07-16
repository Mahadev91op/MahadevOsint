import unittest
from mahadevosint.core.phone import analyze_phone_number

class TestPhoneModule(unittest.TestCase):
    def test_valid_phone_number(self):
        res = analyze_phone_number("+16502530000")
        self.assertTrue(res["success"])
        self.assertTrue(res["is_valid"])
        self.assertEqual(res["country_code"], "1")
        self.assertEqual(res["region"], "Mountain View, CA")
        self.assertEqual(res["number_type"], "Fixed Line or Mobile")

    def test_invalid_phone_number(self):
        res = analyze_phone_number("+1000000")
        self.assertTrue(res["success"])
        self.assertFalse(res["is_valid"])

    def test_broken_phone_format(self):
        res = analyze_phone_number("not-a-phone-number")
        self.assertFalse(res["success"])
        self.assertIn("error", res)
