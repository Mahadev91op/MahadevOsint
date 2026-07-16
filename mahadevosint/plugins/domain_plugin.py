from mahadevosint.core.plugin_manager import BasePlugin

class TyposquatPlugin(BasePlugin):
    @property
    def name(self) -> str:
        return "TyposquatChecker"

    @property
    def description(self) -> str:
        return "Checks if the target domain resembles common brands (typosquatting detection)"

    @property
    def version(self) -> str:
        return "1.0.0"

    def execute(self, target: str) -> dict:
        target = target.strip().lower()
        if "://" in target:
            target = target.split("://")[-1]
        if "/" in target:
            target = target.split("/")[0]
            
        result = {
            "success": True,
            "target": target,
            "is_suspicious": False,
            "matched_brand": "None",
            "reason": "Clear"
        }
        
        brands = ["google.com", "github.com", "microsoft.com", "amazon.com", "apple.com"]
        
        def get_distance(s1, s2):
            if len(s1) > len(s2):
                s1, s2 = s2, s1
            distances = range(len(s1) + 1)
            for i2, c2 in enumerate(s2):
                distances_ = [i2+1]
                for i1, c1 in enumerate(s1):
                    if c1 == c2:
                        distances_.append(distances[i1])
                    else:
                        distances_.append(1 + min((distances[i1], distances[i1+1], distances_[-1])))
                distances = distances_
            return distances[-1]

        for brand in brands:
            if target == brand:
                break
            dist = get_distance(target, brand)
            if dist > 0 and dist <= 2:
                result["is_suspicious"] = True
                result["matched_brand"] = brand
                result["reason"] = f"Domain is very close to official brand '{brand}' (distance={dist})"
                break
                
        return result
