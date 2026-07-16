from mahadevosint.core.plugin_manager import BasePlugin

class PhonePrefixPlugin(BasePlugin):
    @property
    def name(self) -> str:
        return "PhonePrefix"

    @property
    def description(self) -> str:
        return "Identifies metadata mapping matching the country dialing code prefix"

    @property
    def version(self) -> str:
        return "1.0.0"

    def execute(self, target: str) -> dict:
        target = target.strip().replace(" ", "").replace("-", "")
        if not target.startswith("+"):
            target = "+" + target
            
        result = {
            "success": False,
            "target": target,
            "prefix": "Unknown",
            "country_guess": "Unknown"
        }
        
        prefixes = {
            "+1": "North American Numbering Plan (US, Canada, etc.)",
            "+44": "United Kingdom",
            "+91": "India",
            "+86": "China",
            "+33": "France",
            "+49": "Germany",
            "+81": "Japan",
            "+61": "Australia",
            "+7": "Russia / Kazakhstan",
            "+55": "Brazil"
        }
        
        for prefix, country in prefixes.items():
            if target.startswith(prefix):
                result["success"] = True
                result["prefix"] = prefix
                result["country_guess"] = country
                break
                
        if not result["success"]:
            result["success"] = True
            result["message"] = "Dialing prefix not in top registry list"
            
        return result
