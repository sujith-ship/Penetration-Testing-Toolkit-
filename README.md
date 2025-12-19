# Penetration-Testing-Toolkit

## 🚀 Overview

FastScan is a powerful, real-time two-tier port scanner built with Python that combines rapid port discovery with comprehensive service detection and vulnerability analysis. It features an optimized architecture, enhanced service database, and integrated exploit searching capabilities.

## ✨ Key Features

### Core Scanning
- **Two-tier architecture**: Tier 1 (rapid discovery) → Tier 2 (service enrichment)
- **Multiple scan types**: TCP Connect, SYN (requires root), UDP scanning
- **CIDR range support**: Scan entire network ranges with progress tracking
- **Optimized OS detection**: Runs only once per IP address for efficiency
- **Real-time display**: Live progress bars and results tables with Rich UI

### Service Detection
- **Enhanced service database**: Automatically built from nmap-services, /etc/services, and system lookup
- **Banner grabbing**: Protocol-specific probes for accurate service identification
- **Version detection**: Automatic extraction from service banners
- **SSL/TLS inspection**: Certificate information extraction for HTTPS ports

### Vulnerability Assessment
- **SearchSploit integration**: Automatic exploit searching for discovered services
- **Exploit-DB lookup**: Finds relevant vulnerabilities and proof-of-concept code
- **Interactive workflow**: Post-scan vulnerability analysis with user prompts

### Reporting
- **Multiple formats**: TXT, JSON, and PDF report generation
- **Structured output**: Clean, organized results with timestamps and metadata
- **Vulnerability inclusion**: Exploit findings integrated into all report formats

## 🛠 Installation

```bash
# Clone repository
git clone <repository-url>
cd fastscan

# Install dependencies
pip install rich asyncio

# Optional: For SYN scanning
pip install scapy

# Install exploitdb for vulnerability scanning
sudo apt install exploitdb  # Debian/Ubuntu
```

## 📋 Usage Examples

### Basic Scanning
```bash
# Scan single target (default common ports)
python3 fastscan.py -t 192.168.1.1

# Scan specific ports
python3 fastscan.py -t example.com -p 22,80,443,8080

# Scan CIDR range
python3 fastscan.py -c 192.168.1.0/24

# UDP scan
python3 fastscan.py -t target.com --udp -p 53,161
```

### Advanced Features
```bash
# SYN scan (requires root)
sudo python3 fastscan.py -t 192.168.1.1 --syn

# With service scripts and vulnerability scanning
python3 fastscan.py -t target.com --scripts

# Show filtered ports (firewall testing)
python3 fastscan.py -t example.com -f

# Rate-limited scan
python3 fastscan.py -c 10.0.0.0/24 --rate-limit 100
```

### Output Options
```bash
# Save to JSON
python3 fastscan.py -t target.com -o results.json --json

# Save to text file
python3 fastscan.py -t target.com -o report.txt

# Run full vulnerability assessment
python3 fastscan.py -t target.com
# Then answer 'y' to vulnerability and report prompts
```

## 📊 Port Specification

- **Common ports**: Default set of 20+ common services
- **All ports**: `-p all` (1-65535)
- **Well-known**: `-p well-known` (1-1023)
- **Ranges**: `-p 1-1000`
- **Lists**: `-p 22,80,443,8080`

## 🏗 Architecture

1. **Tier 1**: Rapid port discovery using async I/O with configurable concurrency
2. **Tier 2**: Service enrichment, version detection, OS fingerprinting, and script execution
3. **Post-scan**: Vulnerability assessment and report generation

## 📁 Output Files

- **TXT**: Human-readable formatted report
- **JSON**: Structured data for programmatic processing
- **PDF**: Professional report with tables (requires reportlab)

## ⚠️ Legal & Ethical Use

- Only scan networks you own or have explicit permission to test
- Unauthorized scanning may violate laws and regulations
- This tool is for educational and authorized security testing only

## 🐛 Troubleshooting

- **SYN scan not working**: Ensure you have root privileges and Scapy installed
- **No service detection**: Run with `--refresh-db` to update service database
- **Slow scans**: Reduce `--max-concurrency` or increase `--rate-limit`
- **No vulnerability results**: Install `exploitdb` package and ensure searchsploit is in PATH

## 📄 License

Educational use only. Users are responsible for complying with all applicable laws.

---

**Note**: Always obtain proper authorization before scanning any network.
