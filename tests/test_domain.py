import unittest
from unittest.mock import patch, MagicMock
from mahadevosint.core.domain import analyze_domain, fetch_ssl_details

class TestDomainModule(unittest.TestCase):
    @patch("mahadevosint.core.domain.get_dns_records")
    @patch("mahadevosint.core.domain.get_whois_data")
    @patch("mahadevosint.core.domain.fetch_ssl_details")
    def test_domain_analysis(self, mock_ssl, mock_whois, mock_dns):
        mock_dns.return_value = {"A": ["1.1.1.1"], "MX": ["10 mail.example.com"]}
        mock_whois.return_value = {
            "success": True,
            "registrar": "Example Registrar",
            "creation_date": "2020-01-01 00:00:00",
            "expiration_date": "2030-01-01 00:00:00"
        }
        mock_ssl.return_value = {
            "success": True,
            "issuer": "Let's Encrypt",
            "subject_cn": "example.com",
            "expired": False,
            "days_remaining": 30
        }

        res = analyze_domain("example.com")
        
        self.assertTrue(res["success"])
        self.assertEqual(res["domain"], "example.com")
        self.assertEqual(res["dns"]["A"], ["1.1.1.1"])
        self.assertEqual(res["whois"]["registrar"], "Example Registrar")
        self.assertEqual(res["ssl"]["issuer"], "Let's Encrypt")

    @patch("socket.create_connection")
    @patch("ssl.create_default_context")
    def test_fetch_ssl_details_success(self, mock_ssl_context, mock_socket_conn):
        mock_ssock = MagicMock()
        mock_ssock.getpeercert.return_value = {
            "subject": [[("commonName", "example.com")]],
            "issuer": [[("organizationName", "DigiCert")]],
            "notBefore": "Jan 01 00:00:00 2026 GMT",
            "notAfter": "Dec 31 23:59:59 2026 GMT"
        }
        
        mock_context = MagicMock()
        mock_context.wrap_socket.return_value.__enter__.return_value = mock_ssock
        mock_ssl_context.return_value = mock_context
        
        res = fetch_ssl_details("example.com")
        self.assertTrue(res["success"])
        self.assertEqual(res["subject_cn"], "example.com")
        self.assertEqual(res["issuer"], "DigiCert")
        self.assertEqual(res["valid_to"], "Dec 31 23:59:59 2026 GMT")
