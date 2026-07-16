import ssl
import socket
from datetime import datetime, timezone
from typing import Dict, Any, List

def fetch_ssl_details(hostname: str) -> Dict[str, Any]:
    result = {
        "success": False,
        "issuer": "Unknown",
        "subject_cn": "Unknown",
        "valid_from": "Unknown",
        "valid_to": "Unknown",
        "expired": False,
        "days_remaining": 0
    }
    
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=4) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    result["success"] = True
                    issuer_info = cert.get("issuer", [])
                    for sub in issuer_info:
                        for k, v in sub:
                            if k == "organizationName":
                                result["issuer"] = v
                                break
                    
                    subject_info = cert.get("subject", [])
                    for sub in subject_info:
                        for k, v in sub:
                            if k == "commonName":
                                result["subject_cn"] = v
                                break
                    
                    not_before = cert.get("notBefore")
                    not_after = cert.get("notAfter")
                    result["valid_from"] = not_before
                    result["valid_to"] = not_after
                    
                    try:
                        expiry_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        now = datetime.now(timezone.utc)
                        result["expired"] = now > expiry_date
                        result["days_remaining"] = (expiry_date - now).days
                    except Exception:
                        pass
    except Exception as e:
        result["error"] = f"SSL Connection error: {e}"
        
    return result

def get_whois_data(domain: str) -> Dict[str, Any]:
    import whois
    
    try:
        w = whois.whois(domain)
        
        def format_date(dt):
            if isinstance(dt, list):
                return [d.strftime("%Y-%m-%d %H:%M:%S") if isinstance(d, datetime) else str(d) for d in dt]
            return dt.strftime("%Y-%m-%d %H:%M:%S") if isinstance(dt, datetime) else str(dt)

        return {
            "success": True,
            "registrar": w.registrar or "Unknown",
            "creation_date": format_date(w.creation_date) or "Unknown",
            "expiration_date": format_date(w.expiration_date) or "Unknown",
            "updated_date": format_date(w.updated_date) or "Unknown",
            "name_servers": w.name_servers or [],
            "emails": w.emails or [],
            "status": w.status or []
        }
    except Exception as e:
        return {
            "success": False,
            "error": f"WHOIS Query error: {e}"
        }

def get_dns_records(domain: str) -> Dict[str, List[str]]:
    import dns.resolver
    
    records = {}
    record_types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]
    
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 3
    
    for rtype in record_types:
        records[rtype] = []
        try:
            answers = resolver.resolve(domain, rtype)
            for rdata in answers:
                records[rtype].append(str(rdata))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
            pass
            
    return records

def enumerate_subdomains(domain_str: str) -> List[str]:
    import dns.resolver
    from concurrent.futures import ThreadPoolExecutor
    
    subdomain_prefixes = [
        "www", "mail", "ftp", "admin", "blog", "cpanel", "webmail", 
        "ns1", "ns2", "shop", "dev", "staging", "api", "vpn", 
        "secure", "support", "test", "portal", "cloud", "m"
    ]
    resolved_subdomains = []
    
    resolver = dns.resolver.Resolver()
    resolver.timeout = 0.5
    resolver.lifetime = 0.5
    
    def check_subdomain(prefix: str):
        sub = f"{prefix}.{domain_str}"
        try:
            resolver.resolve(sub, 'A')
            resolved_subdomains.append(sub)
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=10) as executor:
        executor.map(check_subdomain, subdomain_prefixes)
        
    return sorted(resolved_subdomains)

def analyze_domain(domain_str: str, scan_subdomains: bool = False) -> Dict[str, Any]:
    domain_str = domain_str.strip().lower()
    
    if "://" in domain_str:
        domain_str = domain_str.split("://")[-1]
    if "/" in domain_str:
        domain_str = domain_str.split("/")[0]
        
    dns_data = get_dns_records(domain_str)
    whois_data = get_whois_data(domain_str)
    ssl_data = fetch_ssl_details(domain_str)
    
    result = {
        "success": True,
        "domain": domain_str,
        "dns": dns_data,
        "whois": whois_data,
        "ssl": ssl_data,
        "subdomains": []
    }
    
    if scan_subdomains:
        result["subdomains"] = enumerate_subdomains(domain_str)
        
    return result

