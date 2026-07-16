import socket
import ipaddress
from typing import Dict, Any

def scan_common_ports(ip_str: str) -> Dict[int, str]:
    import socket
    from concurrent.futures import ThreadPoolExecutor
    
    common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 8080]
    open_ports = {}
    
    def check_port(port: int):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            result = s.connect_ex((ip_str, port))
            if result == 0:
                # Try banner grabbing
                try:
                    s.sendall(b"Hello\r\n")
                    banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                    # Clean up banner bytes/lines
                    banner = banner.split('\n')[0].strip()[:50]
                except Exception:
                    banner = "Open (No banner)"
                open_ports[port] = banner if banner else "Open"
        except Exception:
            pass
        finally:
            s.close()

    with ThreadPoolExecutor(max_workers=10) as executor:
        executor.map(check_port, common_ports)
        
    return open_ports

def analyze_ip_address(ip_str: str, scan_ports: bool = False) -> Dict[str, Any]:
    import requests
    
    ip_str = ip_str.strip()
    result = {
        "success": False,
        "ip": ip_str,
        "version": "Unknown",
        "is_private": False,
        "reverse_dns": "Unknown",
        "country": "Unknown",
        "country_code": "",
        "region": "Unknown",
        "city": "Unknown",
        "isp": "Unknown",
        "asn": "Unknown",
        "timezone": "Unknown",
        "latitude": 0.0,
        "longitude": 0.0,
        "organization": "Unknown",
        "open_ports": {}
    }

    try:
        ip_obj = ipaddress.ip_address(ip_str)
        result["version"] = f"IPv{ip_obj.version}"
        result["is_private"] = ip_obj.is_private
    except ValueError:
        result["error"] = "Invalid IP Address format"
        return result

    try:
        hostname, _, _ = socket.gethostbyaddr(ip_str)
        result["reverse_dns"] = hostname
    except (socket.herror, socket.gaierror, OSError):
        result["reverse_dns"] = "None found"

    if result["is_private"]:
        result["success"] = True
        result["country"] = "Private Network"
        result["isp"] = "RFC 1918 Private IP"
        if scan_ports:
            result["open_ports"] = scan_common_ports(ip_str)
        return result

    try:
        response = requests.get(
            f"http://ip-api.com/json/{ip_str}?fields=status,message,country,countryCode,regionName,city,timezone,isp,org,as,lat,lon",
            timeout=5
        )
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                result["success"] = True
                result["country"] = data.get("country", "Unknown")
                result["country_code"] = data.get("countryCode", "")
                result["region"] = data.get("regionName", "Unknown")
                result["city"] = data.get("city", "Unknown")
                result["timezone"] = data.get("timezone", "Unknown")
                result["isp"] = data.get("isp", "Unknown")
                result["organization"] = data.get("org", "Unknown")
                result["asn"] = data.get("as", "Unknown")
                result["latitude"] = data.get("lat", 0.0)
                result["longitude"] = data.get("lon", 0.0)
            else:
                result["error"] = data.get("message", "GeoIP lookup failed")
        else:
            result["error"] = f"HTTP Error {response.status_code}"
    except requests.RequestException as e:
        result["error"] = f"Network error during GeoIP lookup: {e}"

    if scan_ports:
        result["open_ports"] = scan_common_ports(ip_str)

    return result

