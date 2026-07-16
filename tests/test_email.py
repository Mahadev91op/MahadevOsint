import unittest
from unittest.mock import patch, MagicMock
from mahadevosint.core.email import analyze_email

class TestEmailModule(unittest.TestCase):
    def test_invalid_email_format(self):
        res = analyze_email("invalid-email-address")
        self.assertFalse(res["success"])
        self.assertFalse(res["valid_format"])
        self.assertIn("error", res)

    def test_disposable_email_detection(self):
        res = analyze_email("testuser@guerrillamail.com")
        self.assertTrue(res["valid_format"])
        self.assertTrue(res["is_disposable"])

    @patch("dns.resolver.Resolver.resolve")
    @patch("mahadevosint.core.email.check_smtp_security")
    def test_valid_email_analysis_mocked(self, mock_smtp_check, mock_resolve):
        mock_mx = MagicMock()
        mock_mx.preference = 10
        mock_mx.exchange = "mail.example.com"
        mock_resolve.return_value = [mock_mx]
        
        mock_smtp_check.return_value = {
            "connected": True,
            "banner": "220 mail.example.com ESMTP",
            "has_starttls": True
        }

        res = analyze_email("user@example.com")
        
        self.assertTrue(res["success"])
        self.assertTrue(res["valid_format"])
        self.assertFalse(res["is_disposable"])
        self.assertEqual(res["domain"], "example.com")
        self.assertEqual(len(res["mx_records"]), 1)
        self.assertEqual(res["mx_records"][0]["exchange"], "mail.example.com")
        self.assertTrue(res["smtp_security"]["has_starttls"])
        self.assertTrue(res["smtp_security"]["connected"])
