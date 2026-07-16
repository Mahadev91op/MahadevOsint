import csv
import time
import re
import concurrent.futures
from pathlib import Path
from typing import Dict, Any, List, Generator

from mahadevosint.config.settings import settings, logger
from mahadevosint.core.phone import analyze_phone_number
from mahadevosint.core.ip import analyze_ip_address
from mahadevosint.core.domain import analyze_domain
from mahadevosint.core.url import analyze_url
from mahadevosint.core.email import analyze_email

IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]+$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?\d{7,15}$")
URL_RE = re.compile(r"^https?://|www\.")

class BatchProcessor:
    def __init__(self, db_repo=None):
        self.db_repo = db_repo

    def auto_detect_type(self, target: str) -> str:
        target = target.strip()
        if IP_RE.match(target):
            return "ip"
        elif EMAIL_RE.match(target):
            return "email"
        elif PHONE_RE.match(target):
            return "phone"
        elif URL_RE.match(target) or "/" in target:
            return "url"
        else:
            return "domain"

    def read_targets(self, file_path: Path) -> List[Dict[str, str]]:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Batch target file not found: {file_path}")

        targets = []
        suffix = path.suffix.lower()

        if suffix == ".txt":
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    val = line.strip()
                    if val and not val.startswith("#"):
                        targets.append({
                            "target": val,
                            "type": self.auto_detect_type(val)
                        })

        elif suffix == ".csv":
            with open(path, "r", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                if not reader.fieldnames or ("target" not in [fn.lower() for fn in reader.fieldnames]):
                    f.seek(0)
                    raw_reader = csv.reader(f)
                    for row in raw_reader:
                        if row:
                            val = row[0].strip()
                            targets.append({
                                "target": val,
                                "type": self.auto_detect_type(val)
                            })
                else:
                    header_map = {fn.lower(): fn for fn in reader.fieldnames}
                    target_col = header_map.get("target")
                    type_col = header_map.get("type") or header_map.get("module")
                    
                    for row in reader:
                        val = row.get(target_col, "").strip()
                        if val:
                            m_type = row.get(type_col, "").strip() if type_col else self.auto_detect_type(val)
                            targets.append({
                                "target": val,
                                "type": m_type or self.auto_detect_type(val)
                            })

        elif suffix in [".xlsx", ".xls"]:
            import openpyxl
            
            wb = openpyxl.load_workbook(path, read_only=True)
            sheet = wb.active
            rows = list(sheet.iter_rows(values_only=True))
            if rows:
                headers = [str(cell).lower() if cell is not None else "" for cell in rows[0]]
                if "target" in headers:
                    target_idx = headers.index("target")
                    type_idx = headers.index("type") if "type" in headers else (headers.index("module") if "module" in headers else -1)
                    
                    for row in rows[1:]:
                        if len(row) > target_idx and row[target_idx] is not None:
                            val = str(row[target_idx]).strip()
                            if val:
                                m_type = str(row[type_idx]).strip() if (type_idx != -1 and len(row) > type_idx and row[type_idx] is not None) else self.auto_detect_type(val)
                                targets.append({
                                    "target": val,
                                    "type": m_type
                                })
                else:
                    for row in rows:
                        if row and row[0] is not None:
                            val = str(row[0]).strip()
                            if val:
                                targets.append({
                                    "target": val,
                                    "type": self.auto_detect_type(val)
                                })
            wb.close()
        else:
            raise ValueError("Unsupported file format. Must be .txt, .csv, or .xlsx")

        return targets

    def _process_single_target(self, target_val: str, mod_type: str) -> Dict[str, Any]:
        try:
            if mod_type == "phone":
                res = analyze_phone_number(target_val)
            elif mod_type == "ip":
                res = analyze_ip_address(target_val)
            elif mod_type == "domain":
                res = analyze_domain(target_val)
            elif mod_type == "url":
                res = analyze_url(target_val)
            elif mod_type == "email":
                res = analyze_email(target_val)
            else:
                res = {"success": False, "error": f"Unknown module type: {mod_type}"}
            
            if self.db_repo and res.get("success", False):
                country_code = res.get("country_code") or res.get("ssl", {}).get("country_code")
                domain_name = res.get("domain") or (res.get("parsed", {}).get("hostname") if mod_type == "url" else None)
                
                self.db_repo.add_record(
                    module_name=mod_type,
                    query_target=target_val,
                    results=res,
                    status="success",
                    country_code=country_code,
                    domain_name=domain_name
                )
            return {"success": res.get("success", False), "data": res}
        except Exception as e:
            logger.error(f"Thread batch lookup error for {target_val}: {e}")
            return {"success": False, "data": {"error": str(e)}}

    def run_batch_parallel(
        self,
        targets: List[Dict[str, str]],
        max_workers: int = 5,
        delay: float = 0.0
    ) -> Generator[Dict[str, Any], None, None]:
        total = len(targets)
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_target = {}
            
            for idx, t in enumerate(targets):
                target_val = t["target"]
                mod_type = t["type"].lower().strip()
                
                future = executor.submit(self._process_single_target, target_val, mod_type)
                future_to_target[future] = {
                    "target": target_val,
                    "type": mod_type,
                    "index": idx + 1
                }
                
                if delay > 0 and idx < total - 1:
                    time.sleep(delay)

            for future in concurrent.futures.as_completed(future_to_target):
                meta = future_to_target[future]
                try:
                    outcome = future.result()
                    yield {
                        "index": meta["index"],
                        "total": total,
                        "target": meta["target"],
                        "type": meta["type"],
                        "success": outcome["success"],
                        "data": outcome["data"]
                    }
                except Exception as exc:
                    logger.error(f"Future returned exception: {exc}")
                    yield {
                        "index": meta["index"],
                        "total": total,
                        "target": meta["target"],
                        "type": meta["type"],
                        "success": False,
                        "data": {"error": str(exc)}
                    }
        logger.info(f"Parallel batch run complete for {total} elements.")
