import socket
import time
from urllib.parse import urlparse
from typing import Dict, Any, List

HEADERS_TEMPLATE = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
}

def analyze_url(url_str: str) -> Dict[str, Any]:
    import requests
    
    url_str = url_str.strip()
    if not url_str.startswith(("http://", "https://")):
        url_str = "https://" + url_str

    result = {
        "success": False,
        "input_url": url_str,
        "parsed": {},
        "ip_resolution": "Unknown",
        "status_code": 0,
        "response_time_sec": 0.0,
        "content_type": "Unknown",
        "redirect_chain": [],
        "headers": {},
        "security_headers": {}
    }

    try:
        parsed = urlparse(url_str)
        result["parsed"] = {
            "scheme": parsed.scheme,
            "netloc": parsed.netloc,
            "path": parsed.path,
            "query": parsed.query,
            "hostname": parsed.hostname
        }
        hostname = parsed.hostname
    except Exception as e:
        result["error"] = f"Failed to parse URL: {e}"
        return result

    if not hostname:
        result["error"] = "Could not resolve hostname from URL"
        return result

    try:
        ip_addr = socket.gethostbyname(hostname)
        result["ip_resolution"] = ip_addr
    except (socket.gaierror, OSError) as e:
        result["ip_resolution"] = "Resolution failed"
        result["error"] = f"DNS resolution failed: {e}"
        return result

    try:
        start_time = time.perf_counter()
        response = requests.get(
            url_str,
            headers=HEADERS_TEMPLATE,
            allow_redirects=True,
            timeout=8,
            verify=False
        )
        end_time = time.perf_counter()
        
        result["success"] = True
        result["status_code"] = response.status_code
        result["response_time_sec"] = round(end_time - start_time, 4)
        result["content_type"] = response.headers.get("Content-Type", "Unknown")
        result["headers"] = dict(response.headers)
        
        redirect_chain = []
        if response.history:
            for resp in response.history:
                redirect_chain.append({
                    "url": resp.url,
                    "status_code": resp.status_code,
                    "location": resp.headers.get("Location", "")
                })
        redirect_chain.append({
            "url": response.url,
            "status_code": response.status_code,
            "location": ""
        })
        result["redirect_chain"] = redirect_chain

        security_headers_to_check = {
            "Strict-Transport-Security": "HSTS",
            "Content-Security-Policy": "CSP",
            "X-Frame-Options": "Clickjacking protection",
            "X-Content-Type-Options": "MIME sniffing protection",
            "Referrer-Policy": "Referrer leaks restriction",
            "Permissions-Policy": "Browser feature flags control"
        }

        sec_analysis = {}
        for header, description in security_headers_to_check.items():
            value = response.headers.get(header)
            sec_analysis[header] = {
                "description": description,
                "present": value is not None,
                "value": value or "Missing"
            }
        result["security_headers"] = sec_analysis

    except requests.RequestException as e:
        result["error"] = f"Request failed: {e}"

    return result
