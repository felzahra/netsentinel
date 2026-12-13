# 🛡️ NetSentinel - Network Security Scanner

A Python-based network security scanner that discovers open ports, identifies services, flags common vulnerabilities, and generates professional HTML reports.

## ✨ Features

- 🔍 **Port & Service Detection:** Scans target IPs or subnets with service and version identification (`-sV`).
- ⚠️ **Vulnerability Flagging:** Automatically flags common insecure services (FTP, Telnet, SMB, RDP, HTTP Alt).
- 📄 **HTML Report Generation:** Outputs clean, color-coded HTML reports in the `reports/` directory.
- 📝 **Audit Logging:** Saves timestamped scan logs to the `logs/` directory.
- 🎨 **Rich Terminal Output:** Displays structured, color-coded tables in the console.
- ⚡ **Multi-Threaded & Fast:** Powered by Nmap backend and configurable thread counts.
- 🖥️ **CLI Interface:** Flexible command-line arguments via `argparse`.

---

## 📦 Installation & Project Setup

### 1. System Prerequisites
Make sure **Python 3** and **Nmap** are installed on your system:
```bash
# Ubuntu / Debian / Kali
sudo apt update && sudo apt install -y nmap python3 python3-pip

# Windows
# Download Nmap from https://nmap.org/download.html and add it to PATH
```

### 2. Clone & Install Dependencies
```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/netsentinel.git
cd netsentinel

# (Optional) Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate        # On Linux/macOS
# venv\Scripts\activate         # On Windows

# Install Python dependencies
pip install -r requirements.txt
# Or install directly:
pip install python-nmap rich jinja2
```

### 3. Project Structure & Helper Files
```text
netsentinel/
├── netsentinel.py      # Main scanner script
├── README.md           # Documentation
├── LICENSE             # MIT License
├── requirements.txt    # Python dependencies
├── .gitignore          # Ignored files and folders
├── reports/            # Generated HTML reports
│   └── .gitkeep
├── logs/               # Scan log files
│   └── .gitkeep
└── tests/              # Test scripts
    └── test_scanner.py
```

Create `requirements.txt` and `.gitignore` if setting up from scratch:
```bash
# Create requirements.txt
cat << 'EOF' > requirements.txt
python-nmap==0.7.1
rich==13.7.0
jinja2
EOF

# Create .gitignore
cat << 'EOF' > .gitignore
__pycache__/
*.pyc
logs/*.log
reports/*.html
.env
venv/
.venv/
EOF
```

---

## 🚀 Usage Commands

```bash
# Show help and all available options
python netsentinel.py -h

# Show tool version
python netsentinel.py -v

# Scan a single IP (scans default common ports)
python netsentinel.py -t 192.168.1.5

# Scan an entire subnet (CIDR notation)
python netsentinel.py -t 192.168.1.0/24

# Scan a specific port range
python netsentinel.py -t 192.168.1.5 -p 1-1000

# Scan with custom thread count and save to a specific HTML report
python netsentinel.py -t 192.168.1.5 -p 1-1000 --threads 20 -o report.html

# Run vulnerability check flag
python netsentinel.py -t 192.168.1.5 --vuln-check
```

---

## 📋 CLI Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `-t, --target` | Target IP, range, or CIDR (e.g., `192.168.1.5` or `192.168.1.0/24`) | *Required* |
| `-p, --ports` | Port range or comma-separated list to scan | Common ports (`21,22,23,25,53,80,110,143,443,445,993,995,1723,3306,3389,5432,8080,8443`) |
| `-o, --output` | HTML report filename (saved inside `reports/`) | Auto-generated (`scan_YYYYMMDD_HHMMSS.html`) |
| `--threads` | Number of concurrent threads | `10` |
| `-v, --version` | Show tool version | - |

---

## ⚠️ Flagged Services

NetSentinel automatically highlights these commonly misconfigured or insecure services:

| Port | Service | Security Risk |
| :---: | :--- | :--- |
| **21** | FTP | Often misconfigured, allows anonymous access, cleartext traffic |
| **23** | Telnet | Unencrypted protocol; credentials transmitted in cleartext |
| **445** | SMB | Potential exposure to EternalBlue (`MS17-010`) |
| **3389** | RDP | Frequently exposed to brute-force attacks |
| **8080** | HTTP Alt | Often hosts unpatched internal web applications |

---

## 🧪 Testing Commands

Verify that every feature and error handler works properly before submitting:

```bash
# Test 1: Verify CLI help output
python netsentinel.py -h

# Test 2: Scan localhost
python netsentinel.py -t 127.0.0.1

# Test 3: Scan a custom port range on localhost
python netsentinel.py -t 127.0.0.1 -p 1-100

# Test 4: Generate a named HTML report
python netsentinel.py -t 127.0.0.1 -o test_report.html

# Test 5: Scan a VAPT lab target (e.g., Metasploitable)
python netsentinel.py -t 192.168.56.102

# Test 6: Check version flag
python netsentinel.py -v

# Test 7: Test error handling with an invalid target (should handle gracefully without crashing)
python netsentinel.py -t invalid.host.xyz
```

---

## 🐙 GitHub Setup & Push Commands

To publish your project to a public GitHub repository:

```bash
# 1. Initialize Git in your project folder
git init

# 2. Stage all project files
git add .

# 3. Create your initial commit
git commit -m "Initial commit: NetSentinel v1.0"

# 4. Rename the default branch to main
git branch -M main

# 5. Link your local folder to your GitHub repository
git remote add origin https://github.com/YOUR_USERNAME/netsentinel.git

# 6. Push your code to GitHub
git push -u origin main
```

---

## ⚖️ License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

## 🤝 Contributing

Contributions are welcome! Feel free to fork this repository and submit a Pull Request.

## 📧 Contact

**Your Name** — your.email@example.com  
Project Link: `https://github.com/YOUR_USERNAME/netsentinel`

## ⚠️ Disclaimer

This tool is intended strictly for **authorized security testing and educational purposes**. Only scan networks you own or have explicit written permission to test.