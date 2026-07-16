import unittest
from unittest.mock import patch, MagicMock
from mahadevosint.core.ip import analyze_ip_address

class TestIPModule(unittest.TestCase):
    def test_private_ip(self):
        res = analyze_ip_address("192.168.1.1")
        self.assertTrue(res["success"])
        self.assertTrue(res["is_private"])
        self.assertEqual(res["country"], "Private Network")
        self.assertEqual(res["isp"], "RFC 1918 Private IP")

    def test_invalid_ip_format(self):
        res = analyze_ip_address("999.999.999.999")
        self.assertFalse(res["success"])
        self.assertEqual(res["version"], "Unknown")
        self.assertIn("error", res)

    @patch("requests.get")
    def test_public_ip_mocked(self, mock_get):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "status": "success",
            "country": "United States",
            "countryCode": "US",
            "regionName": "California",
            "city": "Mountain View",
            "timezone": "America/Los_Angeles",
            "isp": "Google LLC",
            "org": "Google LLC",
            "as": "AS15169 Google LLC",
            "lat": 37.422,
            "lon": -122.084
        }
        mock_get.return_value = mock_response

        res = analyze_ip_address("8.8.8.8")
        
        self.assertTrue(res["success"])
        self.assertFalse(res["is_private"])
        self.assertEqual(res["country"], "United States")
        self.assertEqual(res["country_code"], "US")
        self.assertEqual(res["city"], "Mountain View")
        self.assertEqual(res["isp"], "Google LLC")
        self.assertEqual(res["asn"], "AS15169 Google LLC")
