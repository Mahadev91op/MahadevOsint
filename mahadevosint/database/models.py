from datetime import datetime, timezone

class SearchHistory:
    def __init__(self, doc):
        self.id = doc.get("id")
        self.module_name = doc.get("module_name")
        self.query_target = doc.get("query_target")
        self.status = doc.get("status", "success")
        self.results_json = doc.get("results_json")
        self.country_code = doc.get("country_code")
        self.domain_name = doc.get("domain_name")
        
        # Format timestamp properly
        ts = doc.get("timestamp")
        if isinstance(ts, str):
            try:
                self.timestamp = datetime.fromisoformat(ts)
            except Exception:
                self.timestamp = ts
        else:
            self.timestamp = ts

    def to_dict(self):
        ts_str = None
        if hasattr(self.timestamp, "isoformat"):
            ts_str = self.timestamp.isoformat()
        elif self.timestamp:
            ts_str = str(self.timestamp)
            
        return {
            "id": self.id,
            "module_name": self.module_name,
            "query_target": self.query_target,
            "timestamp": ts_str,
            "status": self.status,
            "country_code": self.country_code,
            "domain_name": self.domain_name
        }
