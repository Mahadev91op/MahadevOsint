# MahadevOSINT

An enterprise-grade, production-ready, open-source command line Open Source Intelligence (OSINT) and Digital Investigation toolkit. It is built for security analysts, incident response teams, and authorized researchers to profile network indicators, files, telephone numbers, and email accounts.

---

## Startup Diagnostics

On launch, MahadevOSINT renders a high-fidelity startup banner showing diagnostic state variables:
- Active tool and python runtime versions.
- Host platform OS.
- Current SQLite history database file location under your home folder.
- Active color theme configuration.
- Loaded dynamic plugins.

---

## Directory Sandbox Structure

All configuration options, database files, and audit logs are safely isolated under the user's home namespace directory:
- `~/.mahadevosint/config.toml`: Active configurations (themes, timeouts, and rate limits).
- `~/.mahadevosint/history.db`: Persistent SQLAlchemy SQLite search cache.
- `~/.mahadevosint/logs/`: Diagnostics and security audit logs (`mahadevosint.log`, `audit.log`).
- `~/.mahadevosint/plugins/`: Directory for dynamic user plugins.
- `~/.mahadevosint/exports/` and `~/.mahadevosint/reports/`: Default folders for saved scans and documents.

---

## Installation

1. **Clone the Repository**:
   ```bash
   git clone <repository_url>
   cd "Phone number location"
   ```

2. **Initialize Environment**:
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # Linux/macOS:
   source .venv/bin/activate
   ```

3. **Install Package in Editable Mode**:
   ```bash
   pip install -e .
   ```

4. **Verify Boot**:
   ```bash
   python main.py --help
   ```

---

## 🚀 Step-by-Step Guide in Hinglish (Kaise use karein)

Aap is software ko bina kisi global installation ke direct run kar sakte hain. Niche diye gaye steps ko follow karein:

### Step 1: Software ko Start Kaise Karein (Interactive Cyber Shell)
Terminal ya Command Prompt open karein aur project folder me jaakar ye command type karein:
```bash
python main.py
```
*(Ya fir aap `python main.py shell` ya `python main.py console` bhi type kar sakte khiển)*

Isko run karte hi ek cool animation boot sequence chalega aur aap **Cyber Deck Shell** me enter ho jayenge, jahan prompt aisa dikhega:
`[mahadev@osint-deck]❯`

---

### Step 1.5: Web UI Dashboard Kaise Start Karein (Naya Visual Dashboard!)
Agar aapko command line ke badle ek beautiful hacker web dashboard use karna hai, toh ye follow karein:

1. Terminal me ye command run karein dashboard server start karne ke liye:
   ```bash
   python server.py
   ```
2. Ab apne web browser me jaakar ye link open karein:
   **[http://localhost:8000](http://localhost:8000)**
3. Aapko ek dynamic glowing **Cyberpunk OSINT Dashboard** dikhega, jahan aap tabs switch kar sakte hain, IP, Domain, aur Phone numbers forms ke zariye scan kar sakte hain, aur offline hash crack kar sakte hain.

---

### Step 2: Hacker Terminal Theme Change Karein (Cyber Deck ke andar)
Cyber Deck shell ke andar enter hone ke baad, agar aapko hacker look aur color badalna hai, toh ye commands run karein:
* **Matrix (Neon Green Look):**
  ```bash
  theme matrix
  ```
* **Cyberpunk (Neon Magenta & Cyan Look):**
  ```bash
  theme cyberpunk
  ```
* **Toxic (High-contrast Yellow & Green Look):**
  ```bash
  theme toxic
  ```
* **Dracula (Purple & Green Look):**
  ```bash
  theme dracula
  ```
* **Red Alert (Danger Red Look):**
  ```bash
  theme red_alert
  ```
* **Standard Dark Theme:**
  ```bash
  theme dark
  ```

---

### Step 3: IP Address scan karein aur Ports pata lagayein (Port Scanner)
Kisi bhi IP address ki location nikalne aur uske open ports scan karne ke liye niche di gayi command run karein:
```bash
python main.py ip <ip_address> -p
```
*Example:*
```bash
python main.py ip 8.8.8.8 -p
```
*(Isme `-p` flag open ports aur server banners scan karega.)*

---

### Step 4: Domain details aur Subdomains nikalein (Subdomain Scanner)
Domain ke DNS, WHOIS records aur active subdomains ko enumerate karne ke liye ye command run karein:
```bash
python main.py domain <domain_name> -s
```
*Example:*
```bash
python main.py domain google.com -s
```
*(Isme `-s` flag active subdomains ko auto-enumerate karega.)*

---

### Step 5: Kisi bhi Hash ko Decrypt/Crack karein (Offline Hash Cracker)
MD5, SHA-1 ya SHA-256 hash signatures ko crack karne ke liye niche di gayi command use karein:
```bash
python main.py hash crack --target <hash_value>
```
*Example (MD5 hash for "hello"):*
```bash
python main.py hash crack --target 5d41402abc4b2a76b9719d911017c592
```

---

### Step 6: System Status aur Stats Check karein
Apne toolkit ki diagnostics aur total searches dekhne ke liye:
* Cyber Deck shell ke andar type karein: `status`
* Normal terminal se run karne ke liye type karein: `python main.py stats`

---

### 💡 Pro Shell Tips:
1. **TAB Key:** Command ke beech me `TAB` dabane se subcommands aur options auto-complete ho jayenge.
2. **Up/Down Arrow Keys:** Pehle run ki hui commands ko dobara access karne ke liye use karein.
3. **Exit:** Interactive mode se bahar nikalne ke liye `exit` type karein.

---

## CLI Usage

### Command Summary

- **`phone`**: Validate and profile telephone numbers.
  ```bash
  mahadevosint phone +16502530000 --export pdf
  ```
- **`ip`**: Geological IP coordinates and ASN routing lookup.
  ```bash
  mahadevosint ip 8.8.8.8 --json
  ```
- **`domain`**: WHOIS queries, SSL expiry validation, and DNS mapping.
  ```bash
  mahadevosint domain google.com --markdown
  ```
- **`url`**: Trace redirection routes and audit response headers.
  ```bash
  mahadevosint url https://check.torproject.org
  ```
- **`email`**: Check email formatting, MX records, and SMTP STARTTLS transit security.
  ```bash
  mahadevosint email user@tempmail.com
  ```
- **`hash`**: Generate and compare MD5, SHA1, SHA256, and SHA512 signatures.
  ```bash
  mahadevosint hash calculate --target "MahadevOSINT"
  ```
- **`file`**: magic byte verification and Shannon entropy calculation.
  ```bash
  mahadevosint file analyze /path/to/binary.exe
  ```
- **`qr`**: Generate SVG/PNG QR codes for URLs, plaintext, or VCards.
  ```bash
  mahadevosint qr url -d "https://github.com" -f png
  ```
- **`history`**: CRUD management of search query history.
  ```bash
  mahadevosint history list --module ip
  ```
- **`stats`**: Retrieve OSINT activity metrics.
  ```bash
  mahadevosint stats
  ```
- **`config`**: View or modify configurations.
  ```bash
  mahadevosint config show
  ```
- **`batch`**: Process multi-target files concurrently.
  ```bash
  mahadevosint batch targets.xlsx --threads 10
  ```
- **`plugin`**: Manage dynamic plugins.
  ```bash
  mahadevosint plugin list
  ```

---

## Plugin Architecture

Users can extend MahadevOSINT functionality by writing Python scripts and placing them in `~/.mahadevosint/plugins/`. Custom plugins must inherit from `BasePlugin` inside `mahadevosint.core.plugin_manager`:

```python
from mahadevosint.core.plugin_manager import BasePlugin

class CustomCheckPlugin(BasePlugin):
    @property
    def name(self) -> str:
        return "customcheck"

    @property
    def description(self) -> str:
        return "Custom inspection check"

    def execute(self, target: str) -> dict:
        # Perform custom logic
        return {"success": True, "target": target, "result": "clean"}
```

---

## Compilation / Standalone Binaries

Generate single-binary executables utilizing PyInstaller:
```bash
pip install pyinstaller
pyinstaller mahadevosint.spec
```
Outputs are compiled under `./dist/mahadevosint`.

---

## Contributing

1. Fork the Project.
2. Create your Feature Branch (`git checkout -b feature/AmazingFeature`).
3. Commit your Changes (`git commit -m 'Add some AmazingFeature'`).
4. Push to the Branch (`git push origin feature/AmazingFeature`).
5. Open a Pull Request.

---

## License

MIT License. See [LICENSE](file:///k:/hacking%20tools/Phone%20number%20location/LICENSE) for details.
