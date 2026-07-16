from mahadevosint.core.plugin_manager import BasePlugin

class TorCheckerPlugin(BasePlugin):
    @property
    def name(self) -> str:
        return "TorChecker"

    @property
    def description(self) -> str:
        return "Verifies if target IP address is recorded as an active Tor Exit Node"

    @property
    def version(self) -> str:
        return "1.0.0"

    def execute(self, target: str) -> dict:
        import requests
        
        target = target.strip()
        result = {
            "success": False,
            "target": target,
            "is_tor_exit": False,
            "message": "Lookup failed"
        }
        
        try:
            resp = requests.get("https://check.torproject.org/exit-addresses", timeout=5)
            if resp.status_code == 200:
                result["success"] = True
                if target in resp.text:
                    result["is_tor_exit"] = True
                    result["message"] = f"Warning: {target} is a confirmed active Tor Exit Node!"
                else:
                    result["is_tor_exit"] = False
                    result["message"] = f"IP {target} is not listed as an active Tor Exit Node."
            else:
                result["error"] = f"HTTP error {resp.status_code}"
        except Exception as e:
            result["error"] = str(e)
            
        return result
