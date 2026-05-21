# sxan – Advanced Automated Network & Vulnerability Scanner

```
   ███████╗██╗  ██╗ █████╗ ███╗   ██╗
   ██╔════╝╚██╗██╔╝██╔══██╗████╗  ██║
   ███████╗ ╚███╔╝ ███████║██╔██╗ ██║
   ╚════██║ ██╔██╗ ██╔══██║██║╚██╗██║
   ███████║██╔╝ ██╗██║  ██║██║ ╚████║
   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝
```

A fast, modular network and vulnerability scanner written in Python — built for Kali Linux and penetration testers.

---

## Features

| Module | Description |
|---|---|
| **Host Discovery** | ICMP ping + TCP probe sweep over CIDR ranges |
| **Port Scanner** | Multi-threaded TCP connect scanner (common / all / custom ports) |
| **Banner Grabbing** | Raw socket + SSL banner extraction from open ports |
| **Service Enumeration** | Auto-identifies services from port numbers and banner responses |
| **OS Fingerprinting** | TTL-based + banner-based OS detection (Linux / Windows / Cisco) |
| **SMB Enumeration** | Detects SMBv1 (dangerous!), dialect, workgroup, shares via enum4linux |
| **HTTP Title Grabbing** | Fetches page title, server header, status code, redirects |
| **SSL/TLS Inspection** | Protocol version, cipher suite, cert subject/expiry/self-signed, weak ciphers |
| **Vulnerability Scanner** | Matches banners against known CVE signatures, checks security headers |

---

## Installation

### Quick Install (Kali Linux)
```bash
git clone https://github.com/YOUR_USERNAME/sxan.git
cd sxan
chmod +x install.sh
sudo ./install.sh
```

### Manual
```bash
git clone https://github.com/YOUR_USERNAME/sxan.git
cd sxan
pip3 install -r requirements.txt
python3 sxan.py --help
```

---

## Usage

```bash
# Scan a single host (common ports)
python3 sxan.py 192.168.1.1

# Scan with custom ports
python3 sxan.py 192.168.1.1 -p 22,80,443,3306,5432

# Scan ALL 65535 ports
python3 sxan.py 192.168.1.1 -p all

# Sweep a subnet and scan all live hosts
python3 sxan.py 192.168.1.0/24

# Save results
python3 sxan.py 192.168.1.1 -o report.json
python3 sxan.py 192.168.1.1 -o report.txt

# Speed up with more threads
python3 sxan.py 192.168.1.0/24 --threads 200

# Skip specific modules
python3 sxan.py 192.168.1.1 --no-ssl --no-smb
```

### All Options
```
positional arguments:
  target                Target IP, hostname, or CIDR range

optional arguments:
  -p, --ports           'common' (default), 'all', or comma-separated list
  -t, --threads         Number of threads (default: 100)
  -T, --timeout         Socket timeout in seconds (default: 1.0)
  -o, --output          Save report to file (.json or .txt)
  --discovery           Force host discovery even for single targets
  --no-os               Skip OS fingerprinting
  --no-smb              Skip SMB enumeration
  --no-http             Skip HTTP title grabbing
  --no-ssl              Skip SSL/TLS inspection
```

---

## Vulnerability Detection

sxan checks banners against known CVE signatures including:

- `CVE-2011-2523` – vsftpd 2.3.4 backdoor
- `CVE-2021-41773` / `CVE-2021-42013` – Apache path traversal/RCE
- `CVE-2014-0160` – Heartbleed (OpenSSL 1.0.1)
- `CVE-2017-7269` – IIS 6.0 WebDAV buffer overflow
- SMBv1 detection (EternalBlue surface)
- Unauthenticated Redis / MongoDB / Elasticsearch
- Missing HTTP security headers
- Expired / self-signed TLS certificates
- Weak cipher suites (RC4, 3DES, NULL, EXPORT…)
- And many more…

---

## Requirements

- Python 3.8+
- Kali Linux (or any Debian-based distro)
- `pip install requests` (optional but recommended)
- `enum4linux` (optional, for deep SMB enumeration)

---

## Legal Disclaimer

> **For authorized testing only.**  
> Only scan networks and systems you own or have explicit written permission to test.  
> Unauthorized scanning may be illegal in your jurisdiction.

---

## License

MIT License – see [LICENSE](LICENSE)
