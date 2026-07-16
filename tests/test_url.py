import unittest
from unittest.mock import patch, MagicMock
from mahadevosint.core.url import analyze_url

class TestURLModule(unittest.TestCase):
    @patch("socket.gethostbyname")
    @patch("requests.get")
    def test_url_analysis_success(self, mock_get, mock_gethostbyname):
        mock_gethostbyname.return_value = "93.184.216.34"
        
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {
            "Content-Type": "text/html",
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'"
        }
        mock_response.history = []
        mock_response.url = "https://example.com"
        mock_get.return_value = mock_response

        res = analyze_url("https://example.com")
        
        self.assertTrue(res["success"])
        self.assertEqual(res["ip_resolution"], "93.184.216.34")
        self.assertEqual(res["status_code"], 200)
        self.assertEqual(res["content_type"], "text/html")
        
        sec_headers = res["security_headers"]
        self.assertTrue(sec_headers["Strict-Transport-Security"]["present"])
        self.assertTrue(sec_headers["Content-Security-Policy"]["present"])
        self.assertFalse(sec_headers["X-Frame-Options"]["present"])
