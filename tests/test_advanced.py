import pytest
from unittest.mock import patch, MagicMock
from mahadevosint.core.ip import scan_common_ports
from mahadevosint.core.domain import enumerate_subdomains
from mahadevosint.core.hash_tools import crack_hash_tool

def test_scan_common_ports():
    # Mock socket behavior to test port scanning logic
    with patch('socket.socket') as mock_socket:
        mock_instance = MagicMock()
        # Mock connection success (0) or failure (error code)
        mock_instance.connect_ex.side_effect = lambda addr: 0 if addr[1] == 80 else 111
        mock_socket.return_value = mock_instance
        
        open_ports = scan_common_ports("127.0.0.1")
        assert 80 in open_ports
        assert 443 not in open_ports

def test_enumerate_subdomains():
    # Mock dns.resolver to simulate subdomain discovery
    with patch('dns.resolver.Resolver.resolve') as mock_resolve:
        # Resolve 'www.google.com' but fail on others
        def resolve_side_effect(qname, rdtype='A'):
            if qname.startswith("www."):
                return [MagicMock()]
            raise Exception("NXDOMAIN")
            
        mock_resolve.side_effect = resolve_side_effect
        
        subs = enumerate_subdomains("google.com")
        assert "www.google.com" in subs
        assert "ftp.google.com" not in subs

def test_crack_hash_tool():
    # Test dictionary cracker matching "password" md5 hash
    res_dict = crack_hash_tool("5f4dcc3b5aa765d61d8327deb882cf99")
    assert res_dict["success"] is True
    assert res_dict["plaintext"] == "password"
    assert "Dictionary" in res_dict["method"]
    
    # Test brute force decoding for "abc" sha256 hash
    res_brute = crack_hash_tool("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert res_brute["success"] is True
    assert res_brute["plaintext"] == "abc"
    assert "Bruteforce" in res_brute["method"]
    
    # Test invalid hash length failure
    res_fail = crack_hash_tool("not_a_valid_hash_length")
    assert res_fail["success"] is False
    assert "length" in res_fail["error"]
