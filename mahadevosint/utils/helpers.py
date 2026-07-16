import json
import csv
import sys
from io import StringIO
from typing import Dict, Any, List
from rich.console import Console
from rich.table import Table
from rich.theme import Theme
from mahadevosint.config.settings import settings

console = Console(theme=Theme(settings.colors))

def retheme_console():
    console.push_theme(Theme(settings.colors), inherit=False)

def format_json_output(data: Dict[str, Any]):
    console.print(json.dumps(data, indent=2))

def format_copy_friendly_output(data: Dict[str, Any], parent_key: str = ""):
    flat = flatten_dict(data, parent_key)
    for k, v in flat.items():
        print(f"{k}\t{v}")

def format_csv_output(data: Dict[str, Any]):
    flat = flatten_dict(data)
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["Key", "Value"])
    for k, v in flat.items():
        writer.writerow([k, str(v)])
    console.print(output.getvalue().strip())

def format_markdown_output(data: Dict[str, Any], title: str = "OSINT Audit Report"):
    flat = flatten_dict(data)
    md_lines = [f"# {title}\n", "| Attribute | Value |", "|---|---|"]
    for k, v in flat.items():
        clean_v = str(v).replace("|", "\\|").replace("\n", " ")
        md_lines.append(f"| {k} | {clean_v} |")
    console.print("\n".join(md_lines))

def flatten_dict(d: Dict[str, Any], parent_key: str = "", sep: str = ".") -> Dict[str, Any]:
    items = {}
    for k, v in d.items():
        new_key = f"{parent_key}{sep}{k}" if parent_key else k
        if isinstance(v, dict):
            items.update(flatten_dict(v, new_key, sep=sep))
        elif isinstance(v, list):
            if all(isinstance(x, dict) for x in v):
                formatted = []
                for item in v:
                    formatted.append(", ".join([f"{ki}:{vi}" for ki, vi in item.items()]))
                items[new_key] = " | ".join(formatted)
            else:
                items[new_key] = ", ".join(map(str, v))
        elif isinstance(v, bool):
            items[new_key] = "YES" if v else "NO"
        else:
            items[new_key] = v
    return items

def print_error(message: str):
    console.print(f"[bold red]✘ Error: {message}[/bold red]", file=sys.stderr)

def print_success(message: str):
    console.print(f"[bold green]✔ {message}[/bold green]")
