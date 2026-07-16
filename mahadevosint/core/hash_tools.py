import hashlib
from pathlib import Path
from typing import Dict, Any, Union

def calculate_text_hashes(text: str) -> Dict[str, str]:
    encoded = text.encode("utf-8")
    return {
        "md5": hashlib.md5(encoded).hexdigest(),
        "sha1": hashlib.sha1(encoded).hexdigest(),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "sha512": hashlib.sha512(encoded).hexdigest()
    }

def calculate_file_hashes(file_path: Union[str, Path]) -> Dict[str, str]:
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    md5_hash = hashlib.md5()
    sha1_hash = hashlib.sha1()
    sha256_hash = hashlib.sha256()
    sha512_hash = hashlib.sha512()

    chunk_size = 65536
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            md5_hash.update(chunk)
            sha1_hash.update(chunk)
            sha256_hash.update(chunk)
            sha512_hash.update(chunk)

    return {
        "md5": md5_hash.hexdigest(),
        "sha1": sha1_hash.hexdigest(),
        "sha256": sha256_hash.hexdigest(),
        "sha512": sha512_hash.hexdigest()
    }

def verify_hash(target_value: str, expected_hash: str, is_file: bool = False) -> Dict[str, Any]:
    expected_hash = expected_hash.strip().lower()
    hash_len = len(expected_hash)
    
    hash_type = "unknown"
    if hash_len == 32:
        hash_type = "md5"
    elif hash_len == 40:
        hash_type = "sha1"
    elif hash_len == 64:
        hash_type = "sha256"
    elif hash_len == 128:
        hash_type = "sha512"

    if hash_type == "unknown":
        return {
            "success": False,
            "error": f"Unsupported or invalid expected hash length ({hash_len} chars)"
        }

    try:
        if is_file:
            hashes = calculate_file_hashes(target_value)
        else:
            hashes = calculate_text_hashes(target_value)
            
        calculated = hashes.get(hash_type)
        matches = (calculated == expected_hash)
        
        return {
            "success": True,
            "target": target_value,
            "hash_type": hash_type,
            "expected": expected_hash,
            "calculated": calculated,
            "matches": matches
        }
    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }

def compare_hashes(hash_a: str, hash_b: str) -> Dict[str, Any]:
    hash_a = hash_a.strip().lower()
    hash_b = hash_b.strip().lower()
    return {
        "hash_a": hash_a,
        "hash_b": hash_b,
        "matches": hash_a == hash_b
    }

def crack_hash_tool(hash_str: str) -> Dict[str, Any]:
    import itertools
    import string
    
    hash_str = hash_str.strip().lower()
    hash_len = len(hash_str)
    
    hash_type = "unknown"
    if hash_len == 32:
        hash_type = "md5"
    elif hash_len == 40:
        hash_type = "sha1"
    elif hash_len == 64:
        hash_type = "sha256"
        
    if hash_type == "unknown":
        return {
            "success": False,
            "error": f"Invalid expected hash length ({hash_len} characters). Supports MD5, SHA-1, SHA-256."
        }
        
    # Top common passwords dictionary
    common_passwords = [
        "123456", "password", "123456789", "12345678", "12345", "qwerty", "password123",
        "admin", "root", "1234567", "letmein", "superman", "princess", "welcome",
        "hunter2", "love", "shadow", "monkey", "dragon", "hello", "system", "mahadev",
        "hacker", "pentest", "security", "osint", "cyber", "secret", "user", "pass"
    ]
    
    # Try dictionary search first
    for pwd in common_passwords:
        encoded = pwd.encode('utf-8')
        if hash_type == "md5" and hashlib.md5(encoded).hexdigest() == hash_str:
            return {"success": True, "plaintext": pwd, "method": "Dictionary Attack", "hash_type": hash_type.upper()}
        elif hash_type == "sha1" and hashlib.sha1(encoded).hexdigest() == hash_str:
            return {"success": True, "plaintext": pwd, "method": "Dictionary Attack", "hash_type": hash_type.upper()}
        elif hash_type == "sha256" and hashlib.sha256(encoded).hexdigest() == hash_str:
            return {"success": True, "plaintext": pwd, "method": "Dictionary Attack", "hash_type": hash_type.upper()}
            
    # Fallback to fast bruteforce (alphanumeric up to length 4)
    charset = string.ascii_lowercase + string.digits
    for length in range(1, 5):
        for candidate in itertools.product(charset, repeat=length):
            pwd = "".join(candidate)
            encoded = pwd.encode('utf-8')
            if hash_type == "md5" and hashlib.md5(encoded).hexdigest() == hash_str:
                return {"success": True, "plaintext": pwd, "method": f"Bruteforce Attack (len {length})", "hash_type": hash_type.upper()}
            elif hash_type == "sha1" and hashlib.sha1(encoded).hexdigest() == hash_str:
                return {"success": True, "plaintext": pwd, "method": f"Bruteforce Attack (len {length})", "hash_type": hash_type.upper()}
            elif hash_type == "sha256" and hashlib.sha256(encoded).hexdigest() == hash_str:
                return {"success": True, "plaintext": pwd, "method": f"Bruteforce Attack (len {length})", "hash_type": hash_type.upper()}
                
    return {
        "success": False,
        "error": "Hash not found in common wordlists, and brute force limit (len 4) exceeded.",
        "hash_type": hash_type.upper()
    }

