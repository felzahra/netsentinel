# 🛡️ NetSentinel - Network Security Scanner

A Python-based network security scanner that discovers open ports,
identifies services, flags common vulnerabilities, and generates
professional HTML reports.

## ✨ Features

- 🔍 Port scanning with service + version detection
- ⚠️ Automatic vulnerability flagging for common weak services
- 📄 HTML report generation with color-coded findings
- 📝 Logging to file for audit trail
- 🎨 Rich terminal output with colored tables
- ⚡ Fast scanning with Nmap backend
- 🖥️ Command-line interface with argparse

## 📦 Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/netsentinel.git
cd netsentinel

# Install dependencies
pip install -r requirements.txt

# Make sure nmap is installed on your system
# Ubuntu/Debian: sudo apt install nmap
# Kali: pre-installed
# Windows: download from https://nmap.org/download.html
```

## 🚀 Usage

```bash
# Scan a single IP
python netsentinel.py -t 192.168.1.5

# Scan a subnet
python netsentinel.py -t 192.168.1.0/24

# Scan specific port range
python netsentinel.py -t 192.168.1.5 -p 1-1000

# Generate HTML report
python netsentinel.py -t 192.168.1.5 -o report.html
```

## 📋 Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t, --target` | Target IP, range, or CIDR | *required* |
| `-p, --ports` | Port range to scan | Common ports |
| `-o, --output` | HTML report filename | Auto-generated |
| `--threads` | Number of threads | 10 |
| `-v, --version` | Show version | - |

## ⚠️ Flagged Services

NetSentinel automatically flags these common insecure services:

| Port | Service | Risk |
|------|---------|------|
| 21 | FTP | Anonymous access, cleartext |
| 23 | Telnet | Unencrypted, cleartext credentials |
| 445 | SMB | EternalBlue vulnerability |
| 3389 | RDP | Brute-force target |
| 8080 | HTTP Alt | Unpatched web apps |

## 📁 Project Structure

```
netsentinel/
├── netsentinel.py      # Main scanner script
├── README.md           # This file
├── LICENSE             # MIT License
├── requirements.txt    # Python dependencies
├── reports/            # Generated HTML reports
├── logs/               # Scan log files
└── tests/              # Test scripts
```

## 🔧 Dependencies

- `python-nmap` - Nmap wrapper for Python
- `rich` - Terminal formatting and tables
- `nmap` - System tool (must be installed separately)

## ⚖️ License

This project is licensed under the MIT License - see the
[LICENSE](LICENSE) file for details.

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## 📧 Contact

**Your Name** - your.email@example.com
Project Link: https://github.com/YOUR_USERNAME/netsentinel

## ⚠️ Disclaimer

This tool is for authorized security testing only.
Only scan networks you own or have written permission to test.
## ⚠️  Test Commands to Run

# Test 1: Show help
python netsentinel.py -h
# Should show usage + examples

# Test 2: Scan localhost
python netsentinel.py -t 127.0.0.1
# Should find open ports on your machine

# Test 3: Scan with port range
python netsentinel.py -t 127.0.0.1 -p 1-100
# Should scan ports 1-100

# Test 4: Generate report
python netsentinel.py -t 127.0.0.1 -o test_report.html
# Should create reports/test_report.html

# Test 5: Scan your VAPT target
python netsentinel.py -t 192.168.56.102
# Should show Metasploitable ports!

# Test 6: Check version
python netsentinel.py -v
# Should show: NetSentinel v1.0.0

# Test 7: Error handling (invalid target)
python netsentinel.py -t invalid.host.xyz
# Should show error, NOT crash!

# All tests pass? You're ready to submit!


