import os
import sys
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from dotenv import load_dotenv

import toml

if sys.version_info >= (3, 11):
    import tomllib
else:
    import toml as tomllib

load_dotenv()

# Setup config workspace under ~/.mahadevosint
USER_HOME_DIR = Path.home() / ".mahadevosint"

THEMES = {
    "dark": {
        "success": "bold green",
        "error": "bold red",
        "warning": "bold yellow",
        "info": "bold cyan",
        "highlight": "bold magenta",
        "muted": "dim white",
        "banner": "bold red",
        "red": "red",
        "green": "green",
        "yellow": "yellow",
        "cyan": "cyan",
        "magenta": "magenta",
        "white": "white",
    },
    "matrix": {
        "success": "bold bright_green",
        "error": "bold red",
        "warning": "bold yellow",
        "info": "bold green",
        "highlight": "bold bright_green",
        "muted": "dim green",
        "banner": "bold green",
        "red": "green",
        "green": "bright_green",
        "yellow": "green",
        "cyan": "green",
        "magenta": "bright_green",
        "white": "dim green",
    },
    "cyberpunk": {
        "success": "bold bright_cyan",
        "error": "bold bright_red",
        "warning": "bold bright_yellow",
        "info": "bold bright_magenta",
        "highlight": "bold bright_yellow",
        "muted": "dim white",
        "banner": "bold bright_magenta",
        "red": "bright_magenta",
        "green": "bright_cyan",
        "yellow": "bright_yellow",
        "cyan": "bright_cyan",
        "magenta": "bright_magenta",
        "white": "bright_yellow",
    },
    "toxic": {
        "success": "bold yellow",
        "error": "bold bright_red",
        "warning": "bold orange3",
        "info": "bold bright_green",
        "highlight": "bold bright_yellow",
        "muted": "dim green",
        "banner": "bold bright_green",
        "red": "bright_green",
        "green": "yellow",
        "yellow": "orange3",
        "cyan": "bright_green",
        "magenta": "yellow",
        "white": "dim green",
    },
    "dracula": {
        "success": "bold green",
        "error": "bold red",
        "warning": "bold yellow",
        "info": "bold cyan",
        "highlight": "bold magenta",
        "muted": "dim white",
        "banner": "bold purple",
        "red": "purple",
        "green": "green",
        "yellow": "yellow",
        "cyan": "cyan",
        "magenta": "magenta",
        "white": "white",
    },
    "red_alert": {
        "success": "bold bright_red",
        "error": "bold red",
        "warning": "bold bright_yellow",
        "info": "bold white",
        "highlight": "bold bright_red",
        "muted": "dim red",
        "banner": "bold red",
        "red": "red",
        "green": "red",
        "yellow": "bright_yellow",
        "cyan": "white",
        "magenta": "red",
        "white": "dim red",
    }
}

class Settings:
    def __init__(self):
        self.workspace_dir = USER_HOME_DIR
        self.config_path = self.workspace_dir / "config.toml"
        self._load_defaults()
        self.setup_directories()
        self._load_from_file()
        self._load_from_env()
        self.setup_logging()

    def load_theme_colors(self):
        theme_name = self.theme.lower().strip()
        if theme_name in THEMES:
            self.colors = THEMES[theme_name].copy()
        else:
            self.colors = THEMES["dark"].copy()

    def _load_defaults(self):
        self.db_url = f"sqlite:///{self.workspace_dir / 'history.db'}"
        self.mongo_uri = "mongodb+srv://mahadevtanti191_db_user:maha123@cluster0.g8mfvlt.mongodb.net/?retryWrites=true&w=majority"
        self.exports_dir = self.workspace_dir / "exports"
        self.reports_dir = self.workspace_dir / "reports"
        self.logs_dir = self.workspace_dir / "logs"
        self.log_level = "INFO"
        self.rate_limit_delay = 1.5
        self.theme = "dark"
        self.banner_color = "red"
        self.load_theme_colors()

    def setup_directories(self):
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        
        if not self.config_path.exists():
            self.save_to_file()

    def _load_from_file(self):
        if self.config_path.exists():
            try:
                with open(self.config_path, "rb") as f:
                    data = tomllib.load(f)
                    
                    self.db_url = data.get("db_url", self.db_url)
                    self.mongo_uri = data.get("mongo_uri", self.mongo_uri)
                    
                    exports_path = data.get("exports_dir")
                    if exports_path:
                        self.exports_dir = Path(exports_path)
                        
                    reports_path = data.get("reports_dir")
                    if reports_path:
                        self.reports_dir = Path(reports_path)
                        
                    logs_path = data.get("logs_dir")
                    if logs_path:
                        self.logs_dir = Path(logs_path)
                        
                    self.log_level = data.get("log_level", self.log_level)
                    self.rate_limit_delay = float(data.get("rate_limit_delay", self.rate_limit_delay))
                    self.theme = data.get("theme", self.theme)
                    self.banner_color = data.get("banner_color", self.banner_color)
                    self.load_theme_colors()
                    
                    colors_config = data.get("colors")
                    if colors_config and isinstance(colors_config, dict):
                        self.colors.update(colors_config)
            except Exception as e:
                print(f"[Warning] Failed to parse config.toml: {e}", file=sys.stderr)

    def _load_from_env(self):
        self.db_url = os.getenv("MAHADEVOSINT_DB_URL", self.db_url)
        self.mongo_uri = os.getenv("MAHADEVOSINT_MONGO_URI", self.mongo_uri)
        exports_env = os.getenv("MAHADEVOSINT_EXPORTS_DIR")
        if exports_env:
            self.exports_dir = Path(exports_env)
        reports_env = os.getenv("MAHADEVOSINT_REPORTS_DIR")
        if reports_env:
            self.reports_dir = Path(reports_env)
        logs_env = os.getenv("MAHADEVOSINT_LOGS_DIR")
        if logs_env:
            self.logs_dir = Path(logs_env)
            
        self.log_level = os.getenv("MAHADEVOSINT_LOG_LEVEL", self.log_level)
        self.theme = os.getenv("MAHADEVOSINT_THEME", self.theme)
        self.load_theme_colors()
        
        delay_env = os.getenv("MAHADEVOSINT_RATE_LIMIT_DELAY")
        if delay_env:
            try:
                self.rate_limit_delay = float(delay_env)
            except ValueError:
                pass

    def setup_logging(self):
        log_file = self.logs_dir / "mahadevosint.log"
        audit_file = self.logs_dir / "audit.log"

        level_map = {
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "ERROR": logging.ERROR,
            "CRITICAL": logging.CRITICAL
        }
        numeric_level = level_map.get(self.log_level.upper(), logging.INFO)

        logger = logging.getLogger("mahadevosint")
        logger.setLevel(numeric_level)
        logger.handlers.clear()

        file_handler = RotatingFileHandler(
            log_file, maxBytes=10*1024*1024, backupCount=5, encoding="utf-8"
        )
        formatter = logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

        audit_logger = logging.getLogger("mahadevosint_audit")
        audit_logger.setLevel(logging.INFO)
        audit_logger.handlers.clear()
        
        audit_handler = RotatingFileHandler(
            audit_file, maxBytes=10*1024*1024, backupCount=10, encoding="utf-8"
        )
        audit_formatter = logging.Formatter("%(asctime)s - [AUDIT] - %(message)s")
        audit_handler.setFormatter(audit_formatter)
        audit_logger.addHandler(audit_handler)

    def save_to_file(self):
        data = {
            "db_url": self.db_url,
            "mongo_uri": self.mongo_uri,
            "exports_dir": str(self.exports_dir),
            "reports_dir": str(self.reports_dir),
            "logs_dir": str(self.logs_dir),
            "log_level": self.log_level,
            "rate_limit_delay": self.rate_limit_delay,
            "theme": self.theme,
            "banner_color": self.banner_color,
            "colors": self.colors
        }
        try:
            with open(self.config_path, "w", encoding="utf-8") as f:
                toml.dump(data, f)
        except Exception as e:
            logging.getLogger("mahadevosint").error(f"Failed to write config.toml: {e}")
            raise e

settings = Settings()
logger = logging.getLogger("mahadevosint")
audit_logger = logging.getLogger("mahadevosint_audit")
