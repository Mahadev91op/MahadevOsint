import re
import socket
from typing import Dict, Any, List

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")

DISPOSABLE_DOMAINS = {
    "mailinator.com", "yopmail.com", "guerrillamail.com", "10minutemail.com",
    "trashmail.com", "dispostable.com", "sharklasers.com", "getairmail.com",
    "tempmail.com", "temp-mail.org", "maildrop.cc", "throwawaymail.com",
    "burnburner.com", "harakirimail.com", "mailnesia.com", "mailcatcher.me",
    "generator.email", "fakeinbox.com", "anonymbox.com", "mintemail.com",
    "spambox.us", "jetable.org", "zillamail.com", "spambog.com", "spamex.com",
    "mytrashmail.com", "crazymailing.com", "tempmailaddress.com", "boun.cr",
    "deadaddress.com", "incognitomail.com", "0clickmail.com", "10minutemail.co.za",
    "33mail.com", "tempinbox.com", "getnada.com", "guerrillamailblock.com",
    "guerrillamail.net", "guerrillamail.org", "guerrillamail.biz", "grr.la"
}

def check_smtp_security(mx_host: str) -> Dict[str, Any]:
    sec_info = {
        "connected": False,
        "banner": "None",
        "has_starttls": False,
        "errors": []
    }
    
    try:
        with socket.create_connection((mx_host, 25), timeout=4) as sock:
            sec_info["connected"] = True
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            sec_info["banner"] = banner
            
            sock.sendall(b"EHLO localhost\r\n")
            ehlo_resp = sock.recv(2048).decode("utf-8", errors="ignore")
            
            if "STARTTLS" in ehlo_resp.upper():
                sec_info["has_starttls"] = True
    except Exception as e:
        sec_info["errors"].append(str(e))
        
    return sec_info

def analyze_email(email_str: str) -> Dict[str, Any]:
    import dns.resolver
    
    email_str = email_str.strip()
    result = {
        "success": False,
        "email": email_str,
        "valid_format": False,
        "domain": "Unknown",
        "is_disposable": False,
        "mx_records": [],
        "smtp_security": {
            "connected": False,
            "banner": "None",
            "has_starttls": False
        }
    }

    if not EMAIL_REGEX.match(email_str):
        result["error"] = "Invalid email format syntax"
        return result
        
    result["valid_format"] = True
    domain = email_str.split("@")[-1].lower()
    result["domain"] = domain

    if domain in DISPOSABLE_DOMAINS:
        result["is_disposable"] = True

    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3
        answers = resolver.resolve(domain, "MX")
        mx_list = []
        for rdata in answers:
            mx_list.append({
                "preference": rdata.preference,
                "exchange": str(rdata.exchange).rstrip(".")
            })
        
        mx_list = sorted(mx_list, key=lambda x: x["preference"])
        result["mx_records"] = mx_list
        result["success"] = True
        
        if mx_list:
            primary_mx = mx_list[0]["exchange"]
            sec_details = check_smtp_security(primary_mx)
            result["smtp_security"] = sec_details
            
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers) as e:
        result["error"] = f"Failed to resolve MX records: {e}"
        result["success"] = False

    return result
