import os
import sys
import importlib.util
from pathlib import Path
from typing import Dict, List, Type, Any
from mahadevosint.config.settings import settings, logger

class BasePlugin:
    @property
    def name(self) -> str:
        raise NotImplementedError("Plugins must define a 'name' property.")

    @property
    def description(self) -> str:
        return ""

    @property
    def version(self) -> str:
        return "1.0.0"

    def execute(self, target: str) -> Dict[str, Any]:
        raise NotImplementedError("Plugins must implement the 'execute' method.")


class PluginManager:
    def __init__(self):
        self.plugins: Dict[str, BasePlugin] = {}
        self.user_plugins_dir = settings.workspace_dir / "plugins"
        self.built_in_plugins_dir = Path(__file__).resolve().parent.parent / "plugins"
        
        self.user_plugins_dir.mkdir(parents=True, exist_ok=True)

    def load_plugins(self):
        self.plugins.clear()
        self._scan_directory(self.built_in_plugins_dir)
        self._scan_directory(self.user_plugins_dir)
        logger.info(f"Loaded {len(self.plugins)} plugins: {list(self.plugins.keys())}")

    def _scan_directory(self, dir_path: Path):
        if not dir_path.exists() or not dir_path.is_dir():
            return

        for entry in os.listdir(dir_path):
            if entry.endswith(".py") and not entry.startswith("__"):
                file_path = dir_path / entry
                self._load_plugin_file(file_path)

    def _load_plugin_file(self, file_path: Path):
        module_name = f"mahadevosint.dynamic_plugin.{file_path.stem}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, str(file_path))
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                sys.modules[module_name] = module
                spec.loader.exec_module(module)
                
                for attr_name in dir(module):
                    attr = getattr(module, attr_name)
                    if (
                        isinstance(attr, type) 
                        and issubclass(attr, BasePlugin) 
                        and attr is not BasePlugin
                    ):
                        plugin_instance = attr()
                        self.plugins[plugin_instance.name.lower()] = plugin_instance
        except Exception as e:
            logger.error(f"Failed to dynamically load plugin file {file_path}: {e}")

    def get_plugin_list(self) -> List[Dict[str, str]]:
        return [
            {
                "name": p.name,
                "description": p.description,
                "version": p.version
            }
            for p in self.plugins.values()
        ]

    def execute_plugin(self, name: str, target: str) -> Dict[str, Any]:
        name_lower = name.lower().strip()
        plugin = self.plugins.get(name_lower)
        if not plugin:
            return {"success": False, "error": f"Plugin '{name}' not found."}
            
        try:
            res = plugin.execute(target)
            return {
                "success": res.get("success", True),
                "plugin_name": plugin.name,
                "results": res
            }
        except Exception as e:
            logger.error(f"Error executing plugin {plugin.name}: {e}")
            return {"success": False, "error": str(e)}

plugin_manager = PluginManager()
plugin_manager.load_plugins()
