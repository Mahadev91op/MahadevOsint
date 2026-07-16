import os
import sys
import json
import platform
import datetime
from pathlib import Path
from typing import Optional, List

import typer
from rich.console import Console
from rich.table import Table
from rich.tree import Tree
from rich.theme import Theme
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
import pyfiglet

# Core imports
from mahadevosint.config.settings import settings, logger, audit_logger
from mahadevosint.database.connection import init_db, SessionLocal
from mahadevosint.database.repository import HistoryRepository
from mahadevosint.core.phone import analyze_phone_number
from mahadevosint.core.ip import analyze_ip_address
from mahadevosint.core.domain import analyze_domain
from mahadevosint.core.url import analyze_url
from mahadevosint.core.email import analyze_email
from mahadevosint.core.hash_tools import calculate_text_hashes, calculate_file_hashes, verify_hash, compare_hashes, crack_hash_tool
from mahadevosint.core.file_analysis import analyze_file
from mahadevosint.core.plugin_manager import plugin_manager
from mahadevosint.services.report_generator import ReportGenerator
from mahadevosint.services.batch_processor import BatchProcessor
from mahadevosint.utils.helpers import (
    format_json_output,
    format_csv_output,
    format_markdown_output,
    format_copy_friendly_output,
    print_error,
    print_success
)

app = typer.Typer(
    name="mahadevosint",
    help="MahadevOSINT CLI - Enterprise OSINT & Digital Investigation Command-Line Toolkit",
    no_args_is_help=True
)

console = Console(theme=Theme(settings.colors))

def retheme_all_consoles():
    from mahadevosint.utils.helpers import retheme_console as helpers_retheme
    console.push_theme(Theme(settings.colors), inherit=False)
    helpers_retheme()

init_db()

VERSION = "1.0.0"

def show_banner():
    banner_text = pyfiglet.figlet_format("MahadevOSINT", font="slant")
    
    plugins_loaded = list(plugin_manager.plugins.keys())
    plugins_str = ", ".join([p.capitalize() for p in plugins_loaded]) if plugins_loaded else "None loaded"
    
    db_loc = settings.db_url.replace("sqlite:///", "")
    
    diagnostic_details = (
        f"[bold red]{banner_text}[/bold red]"
        f"[bold cyan]MahadevOSINT Digital Investigation Platform[/bold cyan]\n"
        f"[dim white]------------------------------------------------------------[/dim white]\n"
        f"  [bold]Version:[/bold] {VERSION} | [bold]Python:[/bold] {platform.python_version()} | [bold]OS:[/bold] {platform.system()} {platform.release()}\n"
        f"  [bold]Database:[/bold] {db_loc}\n"
        f"  [bold]CLI Theme:[/bold] {settings.theme} | [bold]Primary Color:[/bold] {settings.banner_color}\n"
        f"  [bold]Loaded Plugins:[/bold] [green]{plugins_str}[/green]\n"
        f"[dim white]------------------------------------------------------------[/dim white]\n"
        f"[yellow]For Defensive Incident Response and Authorized OSINT Research Only.[/yellow]"
    )
    
    console.print(Panel(diagnostic_details, border_style="red", expand=False))

def get_repo():
    db = SessionLocal()
    return HistoryRepository(db), db

def log_search_to_db(repo, module: str, target: str, data: dict):
    try:
        country_code = data.get("country_code") or data.get("ssl", {}).get("country_code")
        domain_name = data.get("domain") or (data.get("parsed", {}).get("hostname") if module == "url" else None)
        
        repo.add_record(
            module_name=module,
            query_target=target,
            results=data,
            status="success" if data.get("success", True) else "failed",
            country_code=country_code,
            domain_name=domain_name
        )
    except Exception as e:
        logger.error(f"Failed to log search history to database: {e}")

def handle_output(
    module: str,
    target: str,
    data: dict,
    json_out: bool,
    csv_out: bool,
    markdown_out: bool,
    copy_friendly: bool,
    export_format: Optional[str],
    output_path: Optional[str]
):
    if json_out:
        format_json_output(data)
    elif csv_out:
        format_csv_output(data)
    elif markdown_out:
        format_markdown_output(data, title=f"OSINT Audit: {module.upper()} - {target}")
    elif copy_friendly:
        format_copy_friendly_output(data)
        
    if export_format:
        export_format = export_format.lower().strip()
        generator = ReportGenerator(settings.exports_dir)
        
        if output_path:
            out_file = Path(output_path)
        else:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_target = "".join([c if c.isalnum() or c in ".-_" else "_" for c in target])
            out_file = settings.exports_dir / f"report_{module}_{safe_target}_{timestamp}.{export_format}"
            
        try:
            if export_format == "json":
                generator.export_json(data, out_file)
            elif export_format == "csv":
                generator.export_csv(module, target, data, out_file)
            elif export_format == "txt":
                generator.export_txt(module, target, data, out_file)
            elif export_format == "markdown":
                generator.export_markdown(module, target, data, out_file)
            elif export_format == "html":
                generator.export_html(module, target, data, out_file)
            elif export_format == "pdf":
                generator.export_pdf(module, target, data, out_file)
            else:
                print_error(f"Unsupported export format '{export_format}'.")
                return
            print_success(f"Report exported successfully to: {out_file.resolve()}")
            audit_logger.info(f"Exported report for target {target} to {out_file}")
        except Exception as e:
            print_error(f"Failed to export report: {e}")

# ----------------- CLI COMMAND IMPLEMENTATIONS -----------------

@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    version: Optional[bool] = typer.Option(None, "--version", "-v", help="Show system version and exit."),
    verbose: bool = typer.Option(False, "--verbose", help="Show verbose debugging logs in runtime."),
    debug: bool = typer.Option(False, "--debug", help="Enable debug logs and print python stack traces on failure.")
):
    if debug:
        settings.log_level = "DEBUG"
        settings.setup_logging()
        logger.debug("Debug Mode Enabled")
        
    if version:
        show_version = pyfiglet.figlet_format("MahadevOSINT", font="slant")
        console.print(f"[bold red]{show_version}[/bold red]v{VERSION}")
        raise typer.Exit()
        
    if ctx.invoked_subcommand is None:
        if sys.stdin.isatty():
            run_interactive_shell()
        else:
            show_banner()
            console.print(ctx.get_help())


def run_interactive_shell():
    import time
    import random
    import shlex
    from prompt_toolkit import PromptSession
    from prompt_toolkit.completion import NestedCompleter
    from prompt_toolkit.history import FileHistory
    from mahadevosint.config.settings import THEMES

    console.print("\n[bold success]>>> CYBER DECK BOOT INITIALIZATION <<<[/bold success]\n")
    time.sleep(0.1)
    
    initializations = [
        "Syncing intelligence database engine...",
        "Decrypting digital investigation registry...",
        "Caching network intelligence endpoints...",
        "Initializing SQLite audit storage backend...",
        "Establishing matrix terminal session..."
    ]
    
    for item in initializations:
        console.print(f"[success][+][/success] {item}", end="")
        time.sleep(random.uniform(0.05, 0.15))
        console.print(" [bold success]SUCCESS[/bold success]")
    
    time.sleep(0.1)
    console.clear()
    
    show_banner()
    
    console.print("\n[info]Welcome to the MahadevOSINT Interactive Cyber Deck console.[/info]")
    console.print("[info]Use TAB for command completions. Type 'help' for details, 'exit' to quit.[/info]\n")
    
    history_file = settings.workspace_dir / "shell_history.txt"
    session = PromptSession(history=FileHistory(str(history_file)))
    
    completer = NestedCompleter.from_nested_dict({
        'phone': None,
        'ip': {
            '--scan-ports': None,
            '-p': None,
            '--json': None,
            '-j': None
        },
        'domain': {
            '--subdomains': None,
            '-s': None,
            '--markdown': None
        },
        'url': None,
        'email': None,
        'hash': {
            'calculate': None,
            'verify': None,
            'compare': None,
            'crack': None
        },
        'file': {
            'analyze': None
        },
        'qr': {
            'url': None,
            'text': None,
            'vcard': None
        },
        'history': {
            'list': None,
            'clear': None
        },
        'stats': None,
        'plugin': {
            'list': None,
            'run': None
        },
        'theme': {
            'dark': None,
            'matrix': None,
            'cyberpunk': None,
            'toxic': None,
            'dracula': None,
            'red_alert': None
        },
        'clear': None,
        'status': None,
        'help': None,
        'exit': None,
        'quit': None
    })
    
    while True:
        try:
            ansi_colors = {
                "dark": "\033[1;36m",      # Cyan
                "matrix": "\033[1;32m",    # Bright green
                "cyberpunk": "\033[1;35m", # Magenta
                "toxic": "\033[1;33m",     # Yellow
                "dracula": "\033[1;34m",   # Blue
                "red_alert": "\033[1;31m"  # Red
            }
            color_code = ansi_colors.get(settings.theme.lower().strip(), "\033[1;36m")
            reset_code = "\033[0m"
            
            prompt_str = f"{color_code}[mahadev@osint-deck]❯ {reset_code}"
            
            user_input = session.prompt(prompt_str, completer=completer).strip()
            if not user_input:
                continue
                
            parts = shlex.split(user_input)
            cmd = parts[0].lower()
            
            if cmd in ('exit', 'quit'):
                console.print("[info]Terminating encrypted deck session. Logging off...[/info]")
                break
            elif cmd == 'clear':
                console.clear()
                continue
            elif cmd == 'help':
                console.print("[highlight]Interactive Cyber Deck Manual[/highlight]")
                console.print("  [success]help[/success]      - Show this manual screen.")
                console.print("  [success]clear[/success]     - Clear active terminal screen.")
                console.print("  [success]status[/success]    - Print OSINT engine statistics & diagnostics.")
                console.print("  [success]theme[/success] [dim]<name>[/] - Shift color profile (matrix, cyberpunk, toxic, dracula, red_alert, dark).")
                console.print("  [success]exit/quit[/success] - Terminate shell session.")
                console.print("\n[highlight]Standard OSINT Subcommands (Pass flags as usual):[/highlight]")
                console.print("  [success]phone[/success] <num>  - Validate and analyze telephone number metadata.")
                console.print("  [success]ip[/success] <target>  - Run IP lookup, geolocation routing, and optional port scans.")
                console.print("  [success]domain[/success] <url> - WHOIS DNS records mapping and subdomains enumeration.")
                console.print("  [success]url[/success] <link>   - Trace redirection pathways and response metrics.")
                console.print("  [success]email[/success] <addr> - Confirm SMTPSTARTTLS MX records validation.")
                console.print("  [success]hash[/success] <action> - Calculate, verify, compare, or crack hashes offline.")
                console.print("  [success]file[/success] <path>  - Analyze file entropy and magic bytes.")
                console.print("  [success]qr[/success] <type>    - Generate standard payload vector QR codes.")
                console.print("  [success]history[/success]     - Manage and search query log databases.")
                console.print("  [success]stats[/success]       - Retrieve global investigation metrics.")
                console.print("  [success]plugin[/success]      - Query or execute active modules plugins.")
                continue
            elif cmd == 'status':
                repo, db = get_repo()
                try:
                    tot = repo.get_total_searches()
                    db_loc = settings.db_url.replace("sqlite:///", "")
                    p_loaded = len(plugin_manager.plugins.keys())
                    
                    table = Table(title="OSINT Cyber Deck Diagnostics", border_style="highlight")
                    table.add_column("System Diagnostic Component", style="info")
                    table.add_column("Operational Value State", style="success")
                    table.add_row("Main Deck Theme Profile", settings.theme.upper())
                    table.add_row("Loaded SQLite Database File", db_loc)
                    table.add_row("Total DB History Searches", str(tot))
                    table.add_row("Dynamic Plugins Loaded Count", str(p_loaded))
                    table.add_row("Python Runtime Version", platform.python_version())
                    table.add_row("Active OS Host Platform", f"{platform.system()} {platform.release()}")
                    console.print(table)
                finally:
                    db.close()
                continue
            elif cmd == 'theme':
                if len(parts) < 2:
                    console.print("[info]Active color themes available:[/info]")
                    for tname in THEMES.keys():
                         console.print(f"  - {tname}")
                    continue
                target_theme = parts[1].lower().strip()
                if target_theme in THEMES:
                    settings.theme = target_theme
                    settings.load_theme_colors()
                    settings.save_to_file()
                    retheme_all_consoles()
                    console.print(f"[success]Color profile successfully shifted to {target_theme.upper()}![/success]")
                else:
                    console.print(f"[error]Invalid theme. Select one of:[/] {', '.join(THEMES.keys())}")
                continue
            
            old_argv = sys.argv
            try:
                sys.argv = ["mahadevosint"] + parts
                app()
            except SystemExit:
                pass
            except Exception as e:
                console.print(f"[error]Execution Error:[/] {e}")
            finally:
                sys.argv = old_argv
                
        except KeyboardInterrupt:
            console.print("\n[info]Use 'exit' to quit or continue scanning.[/info]")
        except EOFError:
            console.print("\n[info]Logging off interactive deck...[/info]")
            break


@app.command(name="shell")
def cmd_shell(
    ctx: typer.Context
):
    """
    Launch the interactive OSINT Cyber Shell.
    """
    run_interactive_shell()


@app.command(name="console")
def cmd_console(
    ctx: typer.Context
):
    """
    Launch the interactive OSINT Cyber Shell (alias of 'shell').
    """
    run_interactive_shell()


@app.command(name="phone")
def cmd_phone(
    ctx: typer.Context,
    phone_number: str = typer.Argument(..., help="Phone number in international formatting (e.g. +16502530000)"),
    default_region: str = typer.Option("US", "--region", "-r", help="Fallback ISO region code if phone has no international prefix"),
    json_out: bool = typer.Option(False, "--json", "-j", help="Output results as raw JSON text"),
    csv_out: bool = typer.Option(False, "--csv", help="Output results as CSV format"),
    markdown_out: bool = typer.Option(False, "--markdown", help="Output results formatted as a Markdown table"),
    copy_friendly: bool = typer.Option(False, "--copy", "-c", help="Output tab-separated flat key-value pairs"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="Export format to save on disk: pdf, csv, html, markdown, txt, json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Custom filepath for the saved report")
):
    """
    Validate and extract carrier, region, and structural metadata for a phone number.

    Arguments:
      PHONE_NUMBER: Target telephone number. Format: +[country_code][national_number]

    Examples:
      mahadevosint phone +16502530000
      mahadevosint phone +919876543210 --export pdf
      mahadevosint phone 4155552671 --region US --json

    Notes:
      Uses the Google phonenumbers library dataset.
    """
    audit_logger.info(f"Phone OSINT query initiated: {phone_number}")
    repo, db = get_repo()
    
    try:
        with console.status("[bold red]Processing phone data...[/bold red]", spinner="bouncingBar"):
            res = analyze_phone_number(phone_number, default_region)
            
        if not res.get("success"):
            print_error(res.get("error", "Failed to parse number."))
            raise typer.Exit(1)
            
        log_search_to_db(repo, "phone", phone_number, res)
        
        if not (json_out or csv_out or markdown_out or copy_friendly):
            show_banner()
            table = Table(title="Phone Number Metadata Details", border_style="red")
            table.add_column("Property Parameter", style="cyan")
            table.add_column("Identified Details", style="white")
            
            table.add_row("Raw Input Target", res["raw_input"])
            table.add_row("Structure Validity", "[green]YES[/green]" if res["is_valid"] else "[red]NO[/red]")
            table.add_row("Possible Number", "[green]YES[/green]" if res["is_possible"] else "[red]NO[/red]")
            table.add_row("International Representation", res.get("international_format", "N/A"))
            table.add_row("National Representation", res.get("national_format", "N/A"))
            table.add_row("Country Dial Code", res.get("country_code", "N/A"))
            table.add_row("Carrier Telecom", res.get("carrier", "N/A"))
            table.add_row("Location/Region Name", res.get("region", "N/A"))
            table.add_row("Timezones", ", ".join(res.get("timezones", [])))
            table.add_row("Telephone Number Type", res.get("number_type", "N/A"))
            console.print(table)
            
        handle_output("phone", phone_number, res, json_out, csv_out, markdown_out, copy_friendly, export, output)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"Phone lookup failed: {e}")
        raise typer.Exit(1)
    finally:
        db.close()


@app.command(name="ip")
def cmd_ip(
    ctx: typer.Context,
    ip_addr: str = typer.Argument(..., help="IPv4 or IPv6 address to analyze"),
    scan_ports: bool = typer.Option(False, "--scan-ports", "-p", help="Perform multithreaded common TCP port scan"),
    json_out: bool = typer.Option(False, "--json", "-j", help="Output results as raw JSON text"),
    csv_out: bool = typer.Option(False, "--csv", help="Output results as CSV format"),
    markdown_out: bool = typer.Option(False, "--markdown", help="Output results formatted as a Markdown table"),
    copy_friendly: bool = typer.Option(False, "--copy", "-c", help="Output tab-separated flat key-value pairs"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="Export format to save on disk: pdf, csv, html, markdown, txt, json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Custom filepath for the saved report")
):
    """
    Perform IP geological and network provider AS lookup.

    Arguments:
      IP_ADDR: Target IPv4 or IPv6 address string.

    Examples:
      mahadevosint ip 8.8.8.8
      mahadevosint ip 8.8.8.8 -p
      mahadevosint ip 2606:4700:4700::1111 --json
      mahadevosint ip 192.168.1.5 --copy

    Notes:
      Uses the public ip-api.com database for geolocation lookups.
    """
    audit_logger.info(f"IP OSINT query initiated: {ip_addr}")
    repo, db = get_repo()
    
    try:
        status_msg = "[bold red]Gathering GeoIP & scanning ports...[/bold red]" if scan_ports else "[bold red]Gathering GeoIP details...[/bold red]"
        with console.status(status_msg, spinner="bouncingBar"):
            res = analyze_ip_address(ip_addr, scan_ports=scan_ports)
            
        if not res.get("success"):
            print_error(res.get("error", "GeoIP request failed."))
            raise typer.Exit(1)
            
        log_search_to_db(repo, "ip", ip_addr, res)
        
        if not (json_out or csv_out or markdown_out or copy_friendly):
            show_banner()
            table = Table(title=f"IP Address Geolocation Profile ({res['ip']})", border_style="red")
            table.add_column("Network Parameter", style="cyan")
            table.add_column("Result details", style="white")
            
            table.add_row("Version Protocol", res["version"])
            table.add_row("Local Private Range", "YES" if res["is_private"] else "NO")
            table.add_row("Reverse DNS Hostname", res.get("reverse_dns", "N/A"))
            table.add_row("Country (ISO)", f"{res.get('country')} ({res.get('country_code')})")
            table.add_row("Region/State", res.get("region"))
            table.add_row("City Name", res.get("city"))
            table.add_row("Latitude / Longitude", f"{res.get('latitude')}, {res.get('longitude')}")
            table.add_row("Timezone Profile", res.get("timezone"))
            table.add_row("ISP Company", res.get("isp"))
            table.add_row("Organization Name", res.get("organization"))
            table.add_row("Autonomous System (ASN)", res.get("asn"))
            console.print(table)
            
            if scan_ports:
                console.print()
                ports_table = Table(title=f"Common Ports Discovery Summary", border_style="red")
                ports_table.add_column("TCP Port", style="cyan")
                ports_table.add_column("Banner / Identification Details", style="white")
                open_ports = res.get("open_ports", {})
                if open_ports:
                    for port, banner in sorted(open_ports.items()):
                        ports_table.add_row(str(port), banner)
                else:
                    ports_table.add_row("None", "No common ports resolved as open on target host.")
                console.print(ports_table)
            
        handle_output("ip", ip_addr, res, json_out, csv_out, markdown_out, copy_friendly, export, output)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"IP lookup failed: {e}")
        raise typer.Exit(1)
    finally:
        db.close()


@app.command(name="domain")
def cmd_domain(
    ctx: typer.Context,
    domain: str = typer.Argument(..., help="Domain name target (e.g. github.com)"),
    scan_subdomains: bool = typer.Option(False, "--subdomains", "-s", help="Perform multithreaded subdomain enumeration check"),
    json_out: bool = typer.Option(False, "--json", "-j", help="Output results as raw JSON text"),
    csv_out: bool = typer.Option(False, "--csv", help="Output results as CSV format"),
    markdown_out: bool = typer.Option(False, "--markdown", help="Output results formatted as a Markdown table"),
    copy_friendly: bool = typer.Option(False, "--copy", "-c", help="Output tab-separated flat key-value pairs"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="Export format to save on disk: pdf, csv, html, markdown, txt, json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Custom filepath for the saved report")
):
    """
    Query WHOIS details, resolve active DNS record hierarchies, and verify SSL configurations.

    Arguments:
      DOMAIN: Target hostname.

    Examples:
      mahadevosint domain google.com
      mahadevosint domain google.com -s
      mahadevosint domain check.torproject.org --export html -o ./reports/tor.html
    """
    audit_logger.info(f"Domain query initiated: {domain}")
    repo, db = get_repo()
    
    try:
        status_msg = "[bold red]Gathering Domain diagnostics & subdomains...[/bold red]" if scan_subdomains else "[bold red]Gathering Domain diagnostics...[/bold red]"
        with console.status(status_msg, spinner="bouncingBar"):
            res = analyze_domain(domain, scan_subdomains=scan_subdomains)
            
        log_search_to_db(repo, "domain", domain, res)
        
        if not (json_out or csv_out or markdown_out or copy_friendly):
            show_banner()
            
            dns_tree = Tree("[bold cyan]DNS Records Mapping[/bold cyan]")
            dns_data = res.get("dns", {})
            for rtype, vals in dns_data.items():
                if vals:
                    subtree = dns_tree.add(f"[bold red]{rtype}[/bold red]")
                    for val in vals:
                        subtree.add(val)
                else:
                    dns_tree.add(f"[dim white]{rtype}: (Empty)[/dim white]")
            console.print(dns_tree)
            console.print()
            
            whois_data = res.get("whois", {})
            whois_table = Table(title="WHOIS Domain Registration Details", border_style="red")
            whois_table.add_column("Registry Parameter", style="cyan")
            whois_table.add_column("Details", style="white")
            
            if whois_data.get("success", False):
                whois_table.add_row("Registrar Agency", whois_data.get("registrar"))
                whois_table.add_row("Creation Date", str(whois_data.get("creation_date")))
                whois_table.add_row("Expiration Date", str(whois_data.get("expiration_date")))
                whois_table.add_row("Updated Date", str(whois_data.get("updated_date")))
                whois_table.add_row("Nameservers List", ", ".join(whois_data.get("name_servers", [])))
                whois_table.add_row("Contact Emails", ", ".join(whois_data.get("emails", [])))
            else:
                whois_table.add_row("Registry Fetch Status", f"[bold red]Failed: {whois_data.get('error')}[/bold red]")
            console.print(whois_table)
            console.print()

            ssl_data = res.get("ssl", {})
            ssl_table = Table(title="SSL/TLS Certificate Validity Details", border_style="red")
            ssl_table.add_column("SSL Attribute", style="cyan")
            ssl_table.add_column("Details", style="white")
            
            if ssl_data.get("success", False):
                ssl_table.add_row("Certificate CommonName (CN)", ssl_data.get("subject_cn"))
                ssl_table.add_row("Certificate Issuer", ssl_data.get("issuer"))
                ssl_table.add_row("Valid From Date", ssl_data.get("valid_from"))
                ssl_table.add_row("Valid Until Date", ssl_data.get("valid_to"))
                
                expired = ssl_data.get("expired")
                status = "[bold red]EXPIRED[/bold red]" if expired else f"[bold green]VALID ({ssl_data.get('days_remaining')} days left)[/bold green]"
                ssl_table.add_row("Status Check", status)
            else:
                ssl_table.add_row("SSL Connection Status", f"[bold red]Failed: {ssl_data.get('error')}[/bold red]")
            console.print(ssl_table)
            
            if scan_subdomains:
                console.print()
                sub_table = Table(title="Subdomain Enumeration Mapping Results", border_style="red")
                sub_table.add_column("Resolved Active Subdomain Hostnames", style="cyan")
                sub_list = res.get("subdomains", [])
                if sub_list:
                    for sub in sub_list:
                        sub_table.add_row(sub)
                else:
                    sub_table.add_row("No common active subdomains resolved successfully.")
                console.print(sub_table)
            
        handle_output("domain", domain, res, json_out, csv_out, markdown_out, copy_friendly, export, output)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"Domain diagnostics failed: {e}")
        raise typer.Exit(1)
    finally:
        db.close()


@app.command(name="url")
def cmd_url(
    ctx: typer.Context,
    url_target: str = typer.Argument(..., help="URL string to resolve (e.g. https://www.google.com)"),
    json_out: bool = typer.Option(False, "--json", "-j", help="Output results as raw JSON text"),
    csv_out: bool = typer.Option(False, "--csv", help="Output results as CSV format"),
    markdown_out: bool = typer.Option(False, "--markdown", help="Output results formatted as a Markdown table"),
    copy_friendly: bool = typer.Option(False, "--copy", "-c", help="Output tab-separated flat key-value pairs"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="Export format to save on disk: pdf, csv, html, markdown, txt, json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Custom filepath for the saved report")
):
    """
    Resolve a URL, audit security headers, and trace redirection routes.

    Arguments:
      URL_TARGET: Fully qualified URL target to resolve.

    Examples:
      mahadevosint url https://github.com
    """
    audit_logger.info(f"URL analysis query initiated: {url_target}")
    repo, db = get_repo()
    
    try:
        with console.status("[bold red]Analyzing URL redirects...[/bold red]", spinner="bouncingBar"):
            res = analyze_url(url_target)
            
        if not res.get("success"):
            print_error(res.get("error", "URL request failed."))
            raise typer.Exit(1)
            
        log_search_to_db(repo, "url", url_target, res)
        
        if not (json_out or csv_out or markdown_out or copy_friendly):
            show_banner()
            
            base_table = Table(title="URL Analysis Overview", border_style="red")
            base_table.add_column("Metric Key", style="cyan")
            base_table.add_column("Details", style="white")
            base_table.add_row("Target Hostname", res.get("parsed", {}).get("hostname"))
            base_table.add_row("Resolved IP Address", res.get("ip_resolution"))
            base_table.add_row("Status Code Return", str(res.get("status_code")))
            base_table.add_row("Response Latency", f"{res.get('response_time_sec')} seconds")
            base_table.add_row("Content-Type Header", res.get("content_type"))
            console.print(base_table)
            console.print()

            redirect_table = Table(title="Redirection Chain Hop Nodes", border_style="red")
            redirect_table.add_column("Hop Count", style="cyan")
            redirect_table.add_column("URL Node Address", style="white")
            redirect_table.add_column("Status Code", style="magenta")
            for idx, hop in enumerate(res.get("redirect_chain", [])):
                redirect_table.add_row(str(idx + 1), hop["url"], str(hop["status_code"]))
            console.print(redirect_table)
            console.print()

            sec_table = Table(title="Security Response Headers Audit", border_style="red")
            sec_table.add_column("Security Header Option", style="cyan")
            sec_table.add_column("Scope / Protection Target", style="white")
            sec_table.add_column("Presence Check", style="white")
            sec_table.add_column("Setting Config Value", style="white")
            
            sec_headers = res.get("security_headers", {})
            for name, meta in sec_headers.items():
                status = "[bold green]Present[/bold green]" if meta["present"] else "[bold red]Missing[/bold red]"
                sec_table.add_row(name, meta["description"], status, meta["value"])
            console.print(sec_table)
            
        handle_output("url", url_target, res, json_out, csv_out, markdown_out, copy_friendly, export, output)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"URL analysis failed: {e}")
        raise typer.Exit(1)
    finally:
        db.close()


@app.command(name="email")
def cmd_email(
    ctx: typer.Context,
    email_addr: str = typer.Argument(..., help="Email target to analyze"),
    json_out: bool = typer.Option(False, "--json", "-j", help="Output results as raw JSON text"),
    csv_out: bool = typer.Option(False, "--csv", help="Output results as CSV format"),
    markdown_out: bool = typer.Option(False, "--markdown", help="Output results formatted as a Markdown table"),
    copy_friendly: bool = typer.Option(False, "--copy", "-c", help="Output tab-separated flat key-value pairs"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="Export format to save on disk: pdf, csv, html, markdown, txt, json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Custom filepath for the saved report")
):
    """
    Validate format syntax, resolve domain MX records, and check SMTP STARTTLS transit security.

    Arguments:
      EMAIL_ADDR: Target email string.

    Examples:
      mahadevosint email contact@github.com
    """
    audit_logger.info(f"Email analysis query initiated: {email_addr}")
    repo, db = get_repo()
    
    try:
        with console.status("[bold red]Verifying email details...[/bold red]", spinner="bouncingBar"):
            res = analyze_email(email_addr)
            
        if not res.get("success"):
            print_error(res.get("error", "Email verification check failed."))
            raise typer.Exit(1)
            
        log_search_to_db(repo, "email", email_addr, res)
        
        if not (json_out or csv_out or markdown_out or copy_friendly):
            show_banner()
            
            table = Table(title=f"Email Target Profiling ({email_addr})", border_style="red")
            table.add_column("Parameter Check", style="cyan")
            table.add_column("Result Details", style="white")
            
            table.add_row("Format Validity Checked", "[green]YES[/green]" if res["valid_format"] else "[red]NO[/red]")
            table.add_row("Domain Suffix Part", res["domain"])
            
            disposable = "[bold red]YES (Blacklisted temp-mail provider)[/bold red]" if res["is_disposable"] else "[green]NO (Standard Email Provider Domain)[/green]"
            table.add_row("Is Disposable/Temp Mail", disposable)
            
            mx_strings = [f"Priority {mx['preference']} -> {mx['exchange']}" for mx in res.get("mx_records", [])]
            table.add_row("MX Exchanger Registry", "\n".join(mx_strings) if mx_strings else "None Resolved")
            
            smtp_sec = res.get("smtp_security", {})
            table.add_row("SMTP Connection (Port 25)", "SUCCESS" if smtp_sec.get("connected") else "FAILED/BLOCKED")
            table.add_row("SMTP Server Greeting Banner", smtp_sec.get("banner", "None"))
            
            tls = "[bold green]YES (STARTTLS supported)[/bold green]" if smtp_sec.get("has_starttls") else "[bold yellow]NO (Plaintext SMTP - STARTTLS transit encryption missing)[/bold yellow]"
            table.add_row("SMTP Transit Security (TLS)", tls)
            console.print(table)
            
        handle_output("email", email_addr, res, json_out, csv_out, markdown_out, copy_friendly, export, output)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"Email check failed: {e}")
        raise typer.Exit(1)
    finally:
        db.close()


@app.command(name="hash")
def cmd_hash(
    ctx: typer.Context,
    action: str = typer.Argument(..., help="Action option: calculate, verify, compare, crack"),
    target: Optional[str] = typer.Option(None, "--target", "-t", help="Input text target, file path, or hash string to resolve/crack"),
    expected: Optional[str] = typer.Option(None, "--expected", "-x", help="Expected hash configuration to match during verification"),
    hash_a: Optional[str] = typer.Option(None, "--hash-a", help="First hash for hash comparison"),
    hash_b: Optional[str] = typer.Option(None, "--hash-b", help="Second hash for hash comparison"),
    is_file: bool = typer.Option(False, "--file", "-f", help="Specify that target parameter references a file path"),
    json_out: bool = typer.Option(False, "--json", "-j", help="Output results as raw JSON text")
):
    """
    Generate, verify, compare, or crack cryptographic checksums (MD5, SHA1, SHA256, SHA512).

    Arguments:
      ACTION: Action parameter. Options: 'calculate', 'verify', 'compare', 'crack'

    Examples:
      mahadevosint hash calculate --target "MahadevOSINT"
      mahadevosint hash crack --target 5d41402abc4b2a76b9719d911017c592
    """
    action = action.lower().strip()
    
    try:
        if action == "calculate":
            if not target:
                print_error("--target is required for 'calculate' action.")
                raise typer.Exit(1)
                
            if is_file:
                with console.status(f"[bold red]Hashing File {target}...[/bold red]", spinner="bouncingBar"):
                    res = calculate_file_hashes(target)
            else:
                res = calculate_text_hashes(target)
                
            if json_out:
                format_json_output(res)
            else:
                show_banner()
                table = Table(title=f"Cryptographic Signatures: {target}", border_style="red")
                table.add_column("Algorithm", style="cyan")
                table.add_column("Computed Hash Signature Value", style="white")
                for algo, hash_val in res.items():
                    table.add_row(algo.upper(), hash_val)
                console.print(table)
                
        elif action == "verify":
            if not target or not expected:
                print_error("Both --target and --expected are required for 'verify' action.")
                raise typer.Exit(1)
                
            res = verify_hash(target, expected, is_file)
            if json_out:
                format_json_output(res)
            else:
                show_banner()
                if not res.get("success"):
                    print_error(res.get("error"))
                else:
                    table = Table(title="Hash Signature Integrity Verification", border_style="red")
                    table.add_column("Parameter", style="cyan")
                    table.add_column("Details", style="white")
                    table.add_row("Target Identifier", res["target"])
                    table.add_row("Algorithm Matched", res["hash_type"].upper())
                    table.add_row("Expected Hash Sign", res["expected"])
                    table.add_row("Calculated Hash Sign", res["calculated"])
                    
                    match = "[bold green]INTEGRITY VERIFIED (MATCH)[/bold green]" if res["matches"] else "[bold red]TAMPERED / MISMATCH[/bold red]"
                    table.add_row("Verification Result", match)
                    console.print(table)
                    
        elif action == "compare":
            if not hash_a or not hash_b:
                print_error("Both --hash-a and --hash-b are required for 'compare' action.")
                raise typer.Exit(1)
                
            res = compare_hashes(hash_a, hash_b)
            if json_out:
                format_json_output(res)
            else:
                show_banner()
                table = Table(title="Double Signature Comparison Check", border_style="red")
                table.add_column("Signature Name", style="cyan")
                table.add_column("Hash String", style="white")
                table.add_row("Signature A", res["hash_a"])
                table.add_row("Signature B", res["hash_b"])
                
                match = "[bold green]IDENTICAL[/bold green]" if res["matches"] else "[bold red]DIFFERENT / MISMATCH[/bold red]"
                table.add_row("Comparison Result", match)
                console.print(table)
                
        elif action == "crack":
            if not target:
                print_error("--target is required for 'crack' action containing the target hash signature.")
                raise typer.Exit(1)
                
            with console.status("[bold red]Initiating offline hash cracking engine...[/bold red]", spinner="bouncingBar"):
                res = crack_hash_tool(target)
                
            if json_out:
                format_json_output(res)
            else:
                show_banner()
                if not res.get("success"):
                    print_error(res.get("error", "Failed to resolve hash."))
                else:
                    panel_content = (
                        f"[bold info]Target Hash Value:[/] {target}\n"
                        f"[bold info]Detected Hash Type:[/] {res.get('hash_type')}\n"
                        f"[bold info]Cracking Technique:[/] {res.get('method')}\n"
                        f"[bold success]Plaintext Decoded:[/] [bold yellow]{res.get('plaintext')}[/]"
                    )
                    console.print(Panel(panel_content, title="[bold success]Hash Cracked Successfully[/bold success]", border_style="green", expand=False))
                    
        else:
            print_error("Invalid action. Select 'calculate', 'verify', 'compare', or 'crack'.")
            raise typer.Exit(1)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(str(e))
        raise typer.Exit(1)


@app.command(name="file")
def cmd_file(
    ctx: typer.Context,
    file_path: str = typer.Argument(..., help="Path to local target file"),
    json_out: bool = typer.Option(False, "--json", "-j", help="Output results as raw JSON text"),
    csv_out: bool = typer.Option(False, "--csv", help="Output results as CSV format"),
    markdown_out: bool = typer.Option(False, "--markdown", help="Output results formatted as a Markdown table"),
    copy_friendly: bool = typer.Option(False, "--copy", "-c", help="Output tab-separated flat key-value pairs"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="Export format to save on disk: pdf, csv, html, markdown, txt, json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Custom filepath for the saved report")
):
    """
    Perform static threat profiling, magic byte checks, and calculate Shannon entropy.

    Arguments:
      FILE_PATH: Local target file path to verify.

    Examples:
      mahadevosint file /path/to/binary.exe
    """
    audit_logger.info(f"File analysis query initiated: {file_path}")
    repo, db = get_repo()
    
    try:
        with console.status(f"[bold red]Running File Analyzer for {file_path}...[/bold red]", spinner="bouncingBar"):
            res = analyze_file(file_path)
            
        if not res.get("success"):
            print_error(res.get("error", "Analysis failed."))
            raise typer.Exit(1)
            
        log_search_to_db(repo, "file", file_path, res)
        
        if not (json_out or csv_out or markdown_out or copy_friendly):
            show_banner()
            
            table = Table(title=f"Static File Report: {res['file_name']}", border_style="red")
            table.add_column("Static Attribute", style="cyan")
            table.add_column("Identified Details / Hashes", style="white")
            
            table.add_row("Absolute File Path", res["file_path"])
            table.add_row("Size (Human Readable)", res["file_size_human"])
            table.add_row("Magic Bytes Format", res["file_type"])
            table.add_row("Shannon Entropy Metric", f"{res['entropy']} (range 0.0 - 8.0)")
            
            risk_color = "red" if "High" in res["risk_profile"] else "green"
            table.add_row("Risk Profile", f"[bold {risk_color}]{res['risk_profile']}[/bold {risk_color}]")
            
            table.add_row("Created Time", res["created_time"])
            table.add_row("Last Modified Time", res["modified_time"])
            table.add_row("Last Accessed Time", res["accessed_time"])
            table.add_row("MD5 Hash Value", res["md5"])
            table.add_row("SHA-1 Hash Value", res["sha1"])
            table.add_row("SHA-256 Hash Value", res["sha256"])
            table.add_row("SHA-512 Hash Value", res["sha512"])
            console.print(table)
            
        handle_output("file", file_path, res, json_out, csv_out, markdown_out, copy_friendly, export, output)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"File analysis failed: {e}")
        raise typer.Exit(1)
    finally:
        db.close()


@app.command(name="qr")
def cmd_qr(
    ctx: typer.Context,
    type_tag: str = typer.Argument(..., help="Payload type: text, url, contact"),
    data: Optional[str] = typer.Option(None, "--data", "-d", help="Payload data string"),
    first_name: str = typer.Option("John", "--first", help="Contact first name"),
    last_name: str = typer.Option("Doe", "--last", help="Contact last name"),
    phone: str = typer.Option("", "--phone", help="Contact telephone phone number"),
    email: str = typer.Option("", "--email", help="Contact email address"),
    org: Optional[str] = typer.Option(None, "--org", help="Contact organization name"),
    title: Optional[str] = typer.Option(None, "--title", help="Contact professional title"),
    url: Optional[str] = typer.Option(None, "--url", help="Contact website url homepage"),
    format_type: str = typer.Option("png", "--format", "-f", help="Output format check: png, svg"),
    filename: Optional[str] = typer.Option(None, "--output", "-o", help="Custom target output filename path")
):
    """
    Generate SVG or PNG QR Codes for plaintext, links, or VCard contacts.

    Arguments:
      TYPE_TAG: Target payload configuration type. Options: 'text', 'url', 'contact'

    Examples:
      mahadevosint qr url -d "https://google.com" --format png
    """
    from mahadevosint.core.qr_tools import generate_qr_code, make_vcard_data
    
    type_tag = type_tag.lower().strip()
    
    try:
        if type_tag == "contact":
            if not phone or not email:
                print_error("Cell phone and email are required to build contact VCARD.")
                raise typer.Exit(1)
            payload = make_vcard_data(first_name, last_name, phone, email, org, title, url)
        else:
            if not data:
                print_error("--data is required for text and url QR formats.")
                raise typer.Exit(1)
            payload = data
            
        if not filename:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = settings.exports_dir / f"qr_{type_tag}_{timestamp}.{format_type}"
        else:
            filename = Path(filename)
            
        with console.status("[bold red]Generating QR image...[/bold red]", spinner="bouncingBar"):
            res = generate_qr_code(payload, filename, format_type)
            
        if not res.get("success"):
            print_error(res.get("error"))
            raise typer.Exit(1)
            
        show_banner()
        table = Table(title="QR Code Generated Details", border_style="red")
        table.add_column("Configuration", style="cyan")
        table.add_column("Details", style="white")
        table.add_row("QR Data Payload Type", type_tag.upper())
        table.add_row("Encoded Content Block", payload.replace("\n", " | "))
        table.add_row("File Graphic Format", res["format"].upper())
        table.add_row("Saved Destination Path", res["file_path"])
        console.print(table)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"Failed to generate QR: {e}")
        raise typer.Exit(1)


@app.command(name="history")
def cmd_history(
    ctx: typer.Context,
    action: str = typer.Argument(..., help="Action option: list, delete, clear, export"),
    module: Optional[str] = typer.Option(None, "--module", "-m", help="Filter logs by module search category"),
    query: Optional[str] = typer.Option(None, "--query", "-q", help="Filter logs containing search target substring"),
    record_id: Optional[int] = typer.Option(None, "--id", help="Target ID of log record for single deletion"),
    export_format: str = typer.Option("csv", "--format", "-f", help="Export format for database: csv, json"),
    output_file: Optional[str] = typer.Option(None, "--output", "-o", help="Target filename destination path")
):
    """
    Search, review, clear, or export SQLite database logs of all past searches.

    Arguments:
      ACTION: Action parameter. Options: 'list', 'delete', 'clear', 'export'

    Examples:
      mahadevosint history list
    """
    action = action.lower().strip()
    repo, db = get_repo()
    
    try:
        if action == "list":
            records = repo.get_history(module_name=module, query_target=query)
            if not records:
                console.print("[yellow]No OSINT search logs found matching database criteria.[/yellow]")
            else:
                show_banner()
                table = Table(title="OSINT Database Search Query History", border_style="red")
                table.add_column("ID", style="cyan")
                table.add_column("Module Category", style="magenta")
                table.add_column("Query Target Address", style="white")
                table.add_column("Status Code", style="white")
                table.add_column("Execution Date Time (UTC)", style="white")
                
                for r in records:
                    status_color = "green" if r.status == "success" else "red"
                    table.add_row(
                        str(r.id),
                        r.module_name.upper(),
                        r.query_target,
                        f"[bold {status_color}]{r.status}[/bold {status_color}]",
                        r.timestamp.strftime("%Y-%m-%d %H:%M:%S") if r.timestamp else "N/A"
                    )
                console.print(table)
                
        elif action == "delete":
            if not record_id:
                print_error("Must specify search --id parameter to delete a single query log.")
                raise typer.Exit(1)
            success = repo.delete_record(record_id)
            if success:
                print_success(f"Record #{record_id} successfully deleted from database.")
            else:
                print_error(f"Record #{record_id} not found in SQLite Database.")
                
        elif action == "clear":
            confirm = typer.confirm("Are you sure you want to permanently delete all search logs inside the SQLite database?")
            if confirm:
                count = repo.clear_all_history()
                print_success(f"Purged {count} search logs from SQLite database.")
                
        elif action == "export":
            records = repo.get_history(module_name=module, query_target=query)
            if not records:
                print_error("Database is empty. Export cancelled.")
                raise typer.Exit(0)
                
            if not output_file:
                timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                output_file = settings.exports_dir / f"database_history_export_{timestamp}.{export_format}"
            else:
                output_file = Path(output_file)
                
            data_list = [r.to_dict() for r in records]
            
            if export_format == "json":
                with open(output_file, "w", encoding="utf-8") as f:
                    json.dump(data_list, f, indent=4)
            else:
                with open(output_file, "w", newline="", encoding="utf-8") as f:
                    writer = csv.writer(f)
                    writer.writerow(["ID", "Module Name", "Query Target", "Timestamp", "Status", "Country Code", "Domain Name"])
                    for r in records:
                        writer.writerow([r.id, r.module_name, r.query_target, r.timestamp, r.status, r.country_code, r.domain_name])
            print_success(f"Database search history exported to {output_file.resolve()}")
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(str(e))
        raise typer.Exit(1)
    finally:
        db.close()


@app.command(name="stats")
def cmd_stats(
    ctx: typer.Context,
    export: bool = typer.Option(False, "--export", "-e", help="Export statistics results to stats.json file")
):
    """
    Display search activity metrics, top searched country totals, and top domain names.

    Examples:
      mahadevosint stats
    """
    repo, db = get_repo()
    
    try:
        total = repo.get_total_searches()
        if total == 0:
            console.print("[bold yellow]No query history matches found. Execute some queries first![/bold yellow]")
            raise typer.Exit(0)
            
        show_banner()
        module_counts = repo.get_module_stats()
        
        overview_table = Table(title="OSINT Engine System Statistics", border_style="red")
        overview_table.add_column("Query Statistic Key", style="cyan")
        overview_table.add_column("Search Counter", style="white")
        overview_table.add_row("Total Queries Logged", str(total))
        for mod, count in module_counts.items():
            overview_table.add_row(f"Searches Category: {mod.upper()}", str(count))
        console.print(overview_table)
        console.print()
        
        countries = repo.get_top_countries(5)
        country_table = Table(title="Top 5 Most Searched Countries", border_style="red")
        country_table.add_column("ISO Country Code", style="cyan")
        country_table.add_column("Searches Count", style="white")
        for c in countries:
            country_table.add_row(c["country_code"], str(c["count"]))
        console.print(country_table)
        console.print()
        
        domains = repo.get_top_domains(5)
        domain_table = Table(title="Top 5 Most Searched Domains", border_style="red")
        domain_table.add_column("Domain Target Name", style="cyan")
        domain_table.add_column("Searches Count", style="white")
        for d in domains:
            domain_table.add_row(d["domain_name"], str(d["count"]))
        console.print(domain_table)
        
        if export:
            export_path = settings.exports_dir / "mahadevosint_stats.json"
            stats_payload = {
                "total_searches": total,
                "module_breakdown": module_counts,
                "top_countries": countries,
                "top_domains": domains,
                "extracted_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
            }
            with open(export_path, "w", encoding="utf-8") as f:
                json.dump(stats_payload, f, indent=4)
            print_success(f"Exported statistics json to: {export_path.resolve()}")
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(str(e))
        raise typer.Exit(1)
    finally:
        db.close()


@app.command(name="config")
def cmd_config(
    ctx: typer.Context,
    action: str = typer.Argument(..., help="Action option: show, set"),
    key: Optional[str] = typer.Option(None, "--key", "-k", help="Configuration parameter option key"),
    value: Optional[str] = typer.Option(None, "--value", "-v", help="New configuration value to save")
):
    """
    Review active sandbox directories or edit settings config.toml options.

    Arguments:
      ACTION: Configuration action. Options: 'show', 'set'

    Examples:
      mahadevosint config show
    """
    action = action.lower().strip()
    
    try:
        if action == "show":
            show_banner()
            table = Table(title="Active MahadevOSINT App Configurations", border_style="red")
            table.add_column("Configuration Option Parameter", style="cyan")
            table.add_column("Currently Configured Setting Value", style="white")
            table.add_row("Database SQLite URL", settings.db_url)
            table.add_row("Exports Folder Dir", str(settings.exports_dir))
            table.add_row("Logs Folder Dir", str(settings.logs_dir))
            table.add_row("Application Log Level", settings.log_level)
            table.add_row("Batch Rate Limit Delay", f"{settings.rate_limit_delay} seconds")
            table.add_row("CLI Color Theme Mode", settings.theme)
            table.add_row("CLI Banner Primary Color", settings.banner_color)
            console.print(table)
            
        elif action == "set":
            if not key or not value:
                print_error("Both --key and --value must be provided for the set command.")
                raise typer.Exit(1)
                
            key = key.lower().strip()
            value = value.strip()
            
            if key == "db_url":
                settings.db_url = value
            elif key == "exports_dir":
                settings.exports_dir = Path(value)
            elif key == "logs_dir":
                settings.logs_dir = Path(value)
            elif key == "log_level":
                if value.upper() not in ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]:
                    raise ValueError("Invalid logging level value.")
                settings.log_level = value.upper()
            elif key == "rate_limit_delay":
                settings.rate_limit_delay = float(value)
            elif key == "theme":
                settings.theme = value
            elif key == "banner_color":
                settings.banner_color = value
            else:
                print_error(f"Setting key '{key}' is invalid.")
                raise typer.Exit(1)
                
            settings.save_to_file()
            settings.setup_directories()
            settings.setup_logging()
            print_success(f"Parameter '{key}' updated successfully in config.toml.")
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(str(e))
        raise typer.Exit(1)


@app.command(name="report")
def cmd_report(
    ctx: typer.Context,
    record_id: int = typer.Argument(..., help="Query history database record ID to compile report for"),
    format_type: str = typer.Option("pdf", "--format", "-f", help="Output report format: pdf, csv, html, markdown, txt, json"),
    output_path: Optional[str] = typer.Option(None, "--output", "-o", help="Custom output filepath")
):
    """
    Compile and export a formatted report from a past query ID stored in the history database.

    Arguments:
      RECORD_ID: Database ID key.

    Examples:
      mahadevosint report 1 --format pdf
    """
    repo, db = get_repo()
    record = repo.get_record_by_id(record_id)
    
    if not record:
        print_error(f"Record #{record_id} does not exist in history database.")
        db.close()
        raise typer.Exit(1)
        
    try:
        results_data = json.loads(record.results_json) if record.results_json else {}
        handle_output(record.module_name, record.query_target, results_data, False, False, False, False, format_type, output_path)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"Failed to generate report: {e}")
        raise typer.Exit(1)
    finally:
        db.close()


@app.command(name="batch")
def cmd_batch(
    ctx: typer.Context,
    file_path: str = typer.Argument(..., help="Path to input target list sheet (CSV, XLSX, or TXT)"),
    delay: Optional[float] = typer.Option(None, "--delay", "-d", help="Custom delay staggering task execution"),
    json_summary: bool = typer.Option(False, "--json", "-j", help="Output batch summary metrics as JSON format"),
    threads: int = typer.Option(5, "--threads", "-t", help="Maximum concurrent threads for scanning lookups")
):
    """
    Process lists of mixed targets (IPs, phones, domains, emails, URLs) concurrently.

    Arguments:
      FILE_PATH: Local target sheet file.

    Examples:
      mahadevosint batch targets.csv --threads 10
    """
    path = Path(file_path)
    if not path.exists():
        print_error(f"Target list file not found: {file_path}")
        raise typer.Exit(1)
        
    repo, db = get_repo()
    processor = BatchProcessor(db_repo=repo)
    
    try:
        targets = processor.read_targets(path)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"Failed to parse target file: {e}")
        db.close()
        raise typer.Exit(1)
        
    if not targets:
        console.print("[yellow]Batch target sheet is empty.[/yellow]")
        db.close()
        raise typer.Exit(0)
        
    delay_sec = delay if delay is not None else settings.rate_limit_delay
    
    show_banner()
    console.print(f"[bold cyan]Initiating Parallel Batch Run[/bold cyan]: Loaded [green]{len(targets)}[/green] targets. Concurrency limit = [magenta]{threads}[/magenta].\n")
    
    success_count = 0
    failure_count = 0
    
    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold red]{task.description}"),
            BarColumn(bar_width=40, complete_style="red", finished_style="green"),
            TaskProgressColumn(),
            console=console
        ) as progress:
            
            task = progress.add_task("Running OSINT batch...", total=len(targets))
            
            for step in processor.run_batch_parallel(targets, max_workers=threads, delay=delay_sec):
                if step["success"]:
                    success_count += 1
                    progress.console.print(f"[green]✔[/green] Processed [cyan]{step['type'].upper()}[/cyan] -> [white]{step['target']}[/white] ([green]SUCCESS[/green])")
                else:
                    failure_count += 1
                    err_msg = step["data"].get("error", "Unknown lookup error")
                    progress.console.print(f"[red]✘[/red] Processed [cyan]{step['type'].upper()}[/cyan] -> [white]{step['target']}[/white] ([red]FAILED: {err_msg}[/red])")
                    
                progress.advance(task)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(f"Batch run crashed: {e}")
        db.close()
        raise typer.Exit(1)
        
    db.close()
    
    summary = {
        "total_processed": len(targets),
        "success_count": success_count,
        "failure_count": failure_count,
        "success_rate": f"{(success_count / len(targets)) * 100:.2f}%" if targets else "0.00%",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
    }
    
    if json_summary:
        console.print("\n=== BATCH SUMMARY JSON ===")
        console.print(json.dumps(summary, indent=2))
    else:
        table = Table(title="Batch Run Summary Report", border_style="red")
        table.add_column("Metric Description", style="cyan")
        table.add_column("Result Metric Value", style="white")
        table.add_row("Total Targets Loaded", str(summary["total_processed"]))
        table.add_row("Success Counter", f"[green]{summary['success_count']}[/green]")
        table.add_row("Failure Counter", f"[red]{summary['failure_count']}[/red]" if failure_count > 0 else "0")
        table.add_row("Overall Success Rate Percentage", f"[bold]{summary['success_rate']}[/bold]")
        console.print("\n")
        console.print(table)


@app.command(name="plugin")
def cmd_plugin(
    ctx: typer.Context,
    action: str = typer.Argument(..., help="Action option: list, run"),
    name: Optional[str] = typer.Option(None, "--name", "-n", help="Target plugin name to execute"),
    target: Optional[str] = typer.Option(None, "--target", "-t", help="Target argument query string for plugin execution"),
    json_out: bool = typer.Option(False, "--json", "-j", help="Output results as raw JSON text")
):
    """
    Search loaded dynamic plugins or execute a custom plugin module.

    Arguments:
      ACTION: Configuration action. Options: 'list', 'run'

    Examples:
      mahadevosint plugin list
      mahadevosint plugin run --name torchecker --target 8.8.8.8
    """
    action = action.lower().strip()
    
    try:
        if action == "list":
            show_banner()
            plist = plugin_manager.get_plugin_list()
            if not plist:
                console.print("[yellow]No active plugins loaded in system.[/yellow]")
            else:
                table = Table(title="Dynamic Plugin Registry Catalog", border_style="red")
                table.add_column("Plugin Key Name", style="cyan")
                table.add_column("Version", style="magenta")
                table.add_column("Description", style="white")
                for p in plist:
                    table.add_row(p["name"], p["version"], p["description"])
                console.print(table)
                
        elif action == "run":
            if not name or not target:
                print_error("Both --name and --target are required to execute a plugin.")
                raise typer.Exit(1)
                
            with console.status(f"[bold red]Executing dynamic plugin {name}...[/bold red]", spinner="bouncingBar"):
                res = plugin_manager.execute_plugin(name, target)
                
            if json_out:
                format_json_output(res)
            else:
                show_banner()
                if not res.get("success"):
                    print_error(res.get("error"))
                else:
                    table = Table(title=f"Plugin Execution Results: {res['plugin_name']}", border_style="red")
                    table.add_column("Parameter Check", style="cyan")
                    table.add_column("Result Details", style="white")
                    
                    flat = res.get("results", {})
                    for k, v in flat.items():
                        table.add_row(k.replace("_", " ").title(), str(v))
                    console.print(table)
        else:
            print_error("Invalid action. Select 'list' or 'run'.")
            raise typer.Exit(1)
    except Exception as e:
        if ctx.parent and ctx.parent.params.get("debug"):
            console.print_exception()
        else:
            print_error(str(e))
        raise typer.Exit(1)
