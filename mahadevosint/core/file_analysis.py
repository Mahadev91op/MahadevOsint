import os
import math
import datetime
from collections import Counter
from pathlib import Path
from typing import Dict, Any
from mahadevosint.core.hash_tools import calculate_file_hashes

MAGIC_BYTES_MAP = {
    b"\x89PNG\r\n\x1a\n": "PNG Image",
    b"\xff\xd8\xff": "JPEG Image",
    b"GIF89a": "GIF Image",
    b"GIF87a": "GIF Image",
    b"%PDF": "PDF Document",
    b"PK\x03\x04": "ZIP archive or OpenXML document (ZIP/DOCX/XLSX/PPTX)",
    b"MZ": "Windows Executable (EXE/DLL/SYS)",
    b"\x7fELF": "Linux Executable/Shared Object (ELF)",
    b"\x1f\x8b": "GZIP Compressed Archive",
    b"BZh": "BZIP2 Compressed Archive",
    b"Rar!\x1a\x07\x00": "RAR Compressed Archive",
    b"Rar!\x1a\x07\x01\x00": "RAR Compressed Archive",
    b"sqlite3\x00": "SQLite Database File",
    b"\xca\xfe\xba\xbe": "Java Class File / Mach-O Executable",
    b"ID3": "MP3 Audio File",
    b"fLaC": "FLAC Audio File",
    b"OggS": "Ogg Media File",
    b"RIFF": "WAV/AVI Format",
    b"wOFF": "WOFF Web Font",
    b"wOF2": "WOFF2 Web Font",
}

def calculate_shannon_entropy(path: Path) -> float:
    if not path.exists() or not path.is_file():
        return 0.0
        
    total_len = path.stat().st_size
    if total_len == 0:
        return 0.0

    counter = Counter()
    chunk_size = 65536
    
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            counter.update(chunk)

    entropy = 0.0
    for count in counter.values():
        p = count / total_len
        entropy -= p * math.log2(p)
        
    return round(entropy, 4)

def detect_file_type_by_magic(path: Path) -> str:
    try:
        with open(path, "rb") as f:
            header = f.read(16)
            
        for magic, file_type in MAGIC_BYTES_MAP.items():
            if header.startswith(magic):
                return file_type
                
        try:
            header.decode("utf-8")
            return "Plain Text / UTF-8 Script"
        except UnicodeDecodeError:
            pass
            
        return "Unknown Binary Format"
    except Exception:
        return "Unreadable File"

def analyze_file(file_path_str: str) -> Dict[str, Any]:
    path = Path(file_path_str)
    
    if not path.exists():
        return {
            "success": False,
            "file_path": file_path_str,
            "error": "File does not exist"
        }
    if not path.is_file():
        return {
            "success": False,
            "file_path": file_path_str,
            "error": "Path exists but is not a regular file"
        }

    try:
        stats = path.stat()
        file_size = stats.st_size
        extension = path.suffix.lower()
        
        c_time = datetime.datetime.fromtimestamp(stats.st_ctime, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        m_time = datetime.datetime.fromtimestamp(stats.st_mtime, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        a_time = datetime.datetime.fromtimestamp(stats.st_atime, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        
        hashes = calculate_file_hashes(path)
        file_type = detect_file_type_by_magic(path)
        entropy = calculate_shannon_entropy(path)
        
        risk_profile = "Standard"
        if entropy > 7.2:
            risk_profile = "High (Compressed/Encrypted/Obfuscated)"
        elif entropy < 1.0:
            risk_profile = "Very Low (Repetitive/Padding)"

        return {
            "success": True,
            "file_name": path.name,
            "file_path": str(path.resolve()),
            "file_size_bytes": file_size,
            "file_size_human": f"{file_size / 1024:.2f} KB" if file_size < 1024*1024 else f"{file_size / (1024*1024):.2f} MB",
            "extension": extension or "None",
            "created_time": c_time,
            "modified_time": m_time,
            "accessed_time": a_time,
            "file_type": file_type,
            "entropy": entropy,
            "risk_profile": risk_profile,
            "md5": hashes.get("md5"),
            "sha1": hashes.get("sha1"),
            "sha256": hashes.get("sha256"),
            "sha512": hashes.get("sha512")
        }
    except Exception as e:
        return {
            "success": False,
            "file_path": file_path_str,
            "error": f"Failed to complete file analysis: {e}"
        }
