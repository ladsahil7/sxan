#!/usr/bin/env python3
# =============================================================================
#   ███████╗██╗  ██╗ █████╗ ███╗   ██╗
#   ██╔════╝╚██╗██╔╝██╔══██╗████╗  ██║
#   ███████╗ ╚███╔╝ ███████║██╔██╗ ██║
#   ╚════██║ ██╔██╗ ██╔══██║██║╚██╗██║
#   ███████║██╔╝ ██╗██║  ██║██║ ╚████║
#   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝
#   Advanced Automated Network & Vulnerability Scanner
#   Author  : sxan project
#   License : MIT
#   Usage   : python3 sxan.py --help
# =============================================================================

import argparse
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import threading
from datetime import datetime
from typing import List, Dict, Optional, Tuple

# ── optional deps (graceful degradation) ──────────────────────────────────────
try:
    import requests
    requests.packages.urllib3.disable_warnings()
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    import impacket
    HAS_IMPACKET = True
except ImportError:
    HAS_IMPACKET = False

# ── ANSI colours ──────────────────────────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    WHITE  = "\033[97m"
    DIM    = "\033[2m"
    MAGENTA= "\033[95m"

def banner():
    print(f"""{C.CYAN}{C.BOLD}
   ███████╗██╗  ██╗ █████╗ ███╗   ██╗
   ██╔════╝╚██╗██╔╝██╔══██╗████╗  ██║
   ███████╗ ╚███╔╝ ███████║██╔██╗ ██║
   ╚════██║ ██╔██╗ ██╔══██║██║╚██╗██║
   ███████║██╔╝ ██╗██║  ██║██║ ╚████║
   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝
{C.RESET}{C.DIM}   Advanced Automated Network & Vulnerability Scanner{C.RESET}
{C.DIM}   ─────────────────────────────────────────────────{C.RESET}
""")

def info(msg):  print(f"  {C.BLUE}[*]{C.RESET} {msg}")
def ok(msg):    print(f"  {C.GREEN}[+]{C.RESET} {msg}")
def warn(msg):  print(f"  {C.YELLOW}[!]{C.RESET} {msg}")
def err(msg):   print(f"  {C.RED}[-]{C.RESET} {msg}")
def sec(msg):   print(f"  {C.MAGENTA}[VULN]{C.RESET} {C.RED}{msg}{C.RESET}")
def head(msg):  print(f"\n{C.CYAN}{C.BOLD}{'─'*52}\n  {msg}\n{'─'*52}{C.RESET}")

# ── Common port / service map ─────────────────────────────────────────────────
COMMON_PORTS = [
    21,22,23,25,53,69,80,110,111,119,123,135,137,138,139,143,
    161,179,194,389,443,445,465,500,512,513,514,515,587,631,
    636,873,902,993,995,1080,1194,1433,1434,1521,1723,2049,
    2082,2083,2086,2087,2095,2096,2375,2376,3000,3306,3389,
    3690,4444,4848,5432,5900,5984,6379,6443,7001,7002,7070,
    8000,8008,8080,8081,8443,8888,9000,9090,9200,9300,10000,
    11211,27017,27018,50000,50070,50075
]

SERVICE_NAMES = {
    21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",69:"TFTP",
    80:"HTTP",110:"POP3",111:"RPCBind",135:"MS-RPC",137:"NetBIOS-NS",
    139:"NetBIOS-SSN",143:"IMAP",161:"SNMP",389:"LDAP",443:"HTTPS",
    445:"SMB",465:"SMTPS",587:"SMTP-Sub",636:"LDAPS",993:"IMAPS",
    995:"POP3S",1433:"MSSQL",1521:"Oracle",2049:"NFS",2375:"Docker",
    3000:"Node/Grafana",3306:"MySQL",3389:"RDP",3690:"SVN",
    4444:"Metasploit",5432:"PostgreSQL",5900:"VNC",5984:"CouchDB",
    6379:"Redis",7001:"WebLogic",8080:"HTTP-Alt",8443:"HTTPS-Alt",
    8888:"Jupyter",9200:"Elasticsearch",11211:"Memcached",27017:"MongoDB"
}

# ── Vulnerability signatures ──────────────────────────────────────────────────
VULN_SIGNATURES = {
    "vsftpd 2.3.4":     "CVE-2011-2523 - vsftpd 2.3.4 backdoor (port 6200)",
    "ProFTPD 1.3.3":    "CVE-2010-4221 - ProFTPD 1.3.3 remote code execution",
    "OpenSSH 7.2p2":    "CVE-2016-6515 - OpenSSH 7.2p2 username enumeration",
    "Apache/2.2":       "Outdated Apache 2.2 - multiple known CVEs",
    "Apache/2.4.49":    "CVE-2021-41773 - Apache 2.4.49 path traversal / RCE",
    "Apache/2.4.50":    "CVE-2021-42013 - Apache 2.4.50 path traversal / RCE",
    "nginx/1.14":       "Outdated nginx 1.14 - consider upgrading",
    "Microsoft-IIS/6.0":"CVE-2017-7269 - IIS 6.0 WebDAV buffer overflow",
    "Microsoft-IIS/7.5":"Outdated IIS 7.5 - multiple known CVEs",
    "Tomcat/6":         "Outdated Tomcat 6 - EOL, multiple CVEs",
    "Tomcat/7":         "Outdated Tomcat 7 - EOL, multiple CVEs",
    "PHP/5":            "Outdated PHP 5.x - EOL, multiple CVEs",
    "PHP/7.0":          "Outdated PHP 7.0 - EOL, multiple CVEs",
    "OpenSSL/1.0.1":    "CVE-2014-0160 - Heartbleed (OpenSSL 1.0.1x)",
    "OpenSSL/1.0.2":    "Outdated OpenSSL 1.0.2 - EOL",
    "Exim 4.87":        "CVE-2017-16943 - Exim 4.87 use-after-free",
    "Exim 4.88":        "CVE-2017-16943 - Exim 4.88 use-after-free",
    "Drupal 7":         "Drupalgeddon - CVE-2014-3704 / CVE-2018-7600",
    "WordPress/4":      "Outdated WordPress 4.x - multiple CVEs",
    "X-Powered-By: PHP/5":"Outdated PHP 5.x visible in headers",
    "redis_version:":   "Redis exposed without auth - potential RCE",
    "MongoDB":          "MongoDB may be running without authentication",
    "Elasticsearch":    "Elasticsearch may be exposed without auth",
}

# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 1 ── Host Discovery
# ═════════════════════════════════════════════════════════════════════════════
class HostDiscovery:
    def ping_host(self, host: str, timeout: float = 1.0) -> bool:
        """ICMP ping via subprocess (requires raw socket or ping binary)."""
        try:
            result = subprocess.run(
                ["ping", "-c", "1", "-W", str(int(timeout)), str(host)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout+1
            )
            return result.returncode == 0
        except Exception:
            return False

    def tcp_probe(self, host: str, ports: List[int] = [80, 443, 22, 445],
                  timeout: float = 1.0) -> bool:
        """TCP SYN probe to determine if host is alive."""
        for port in ports:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    return True
            except Exception:
                pass
        return False

    def is_alive(self, host: str, timeout: float = 1.0) -> bool:
        return self.ping_host(host, timeout) or self.tcp_probe(host, timeout=timeout)

    def discover_range(self, cidr: str, threads: int = 50,
                       timeout: float = 1.0) -> List[str]:
        """Sweep a CIDR range and return live hosts."""
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            # single host
            return [cidr] if self.is_alive(cidr, timeout) else []

        hosts = [str(h) for h in network.hosts()]
        alive = []
        lock = threading.Lock()

        def check(h):
            if self.is_alive(h, timeout):
                with lock:
                    alive.append(h)
                    ok(f"Host alive: {C.WHITE}{h}{C.RESET}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            list(ex.map(check, hosts))

        return sorted(alive, key=lambda x: ipaddress.ip_address(x))

# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 2 ── Port Scanner
# ═════════════════════════════════════════════════════════════════════════════
class PortScanner:
    def scan_port(self, host: str, port: int, timeout: float = 1.0) -> Optional[str]:
        """Return 'open' or None."""
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                return "open"
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None

    def scan_host(self, host: str, ports: List[int],
                  threads: int = 100, timeout: float = 1.0) -> List[int]:
        """Return sorted list of open ports."""
        open_ports = []
        lock = threading.Lock()

        def probe(p):
            if self.scan_port(host, p, timeout):
                with lock:
                    open_ports.append(p)

        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            list(ex.map(probe, ports))

        return sorted(open_ports)

# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 3 ── Banner Grabbing
# ═════════════════════════════════════════════════════════════════════════════
class BannerGrabber:
    HTTP_PROBES = {
        80:  b"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n",
        443: b"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n",
        8080:b"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n",
        8443:b"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n",
    }

    def grab(self, host: str, port: int, timeout: float = 2.0) -> Optional[str]:
        probe = self.HTTP_PROBES.get(port,
                    b"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n"
                    if port in (80,443,8080,8443,8888) else b"")
        if isinstance(probe, bytes) and b"{host}" in probe:
            probe = probe.replace(b"{host}", host.encode())
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                s.settimeout(timeout)
                if port in (443, 8443):
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    s = ctx.wrap_socket(s, server_hostname=host)
                if probe:
                    s.sendall(probe)
                data = b""
                while True:
                    try:
                        chunk = s.recv(1024)
                        if not chunk:
                            break
                        data += chunk
                        if len(data) > 4096:
                            break
                    except Exception:
                        break
            return data.decode("utf-8", errors="replace").strip()
        except Exception:
            return None

# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 4 ── Service Enumeration
# ═════════════════════════════════════════════════════════════════════════════
class ServiceEnum:
    def identify(self, port: int, banner: Optional[str]) -> str:
        svc = SERVICE_NAMES.get(port, "unknown")
        if not banner:
            return svc
        b = banner.lower()
        if "ssh" in b:     svc = "SSH"
        elif "ftp" in b:   svc = "FTP"
        elif "smtp" in b:  svc = "SMTP"
        elif "pop3" in b:  svc = "POP3"
        elif "imap" in b:  svc = "IMAP"
        elif "http" in b:  svc = "HTTP"
        elif "mysql" in b: svc = "MySQL"
        elif "redis" in b: svc = "Redis"
        elif "mongo" in b: svc = "MongoDB"
        elif "rdp" in b or "remote desktop" in b: svc = "RDP"
        return svc

    def extract_version(self, banner: Optional[str]) -> Optional[str]:
        if not banner:
            return None
        patterns = [
            r"(OpenSSH[_\s][\d\.p]+)",
            r"(vsftpd[\s][\d\.]+)",
            r"(ProFTPD[\s][\d\.]+)",
            r"(Apache/[\d\.]+)",
            r"(nginx/[\d\.]+)",
            r"(Microsoft-IIS/[\d\.]+)",
            r"(PHP/[\d\.]+)",
            r"(OpenSSL/[\d\.]+)",
            r"(Exim[\s][\d\.]+)",
            r"(MySQL[\s][\d\.]+)",
            r"(redis_version:[\s][\d\.]+)",
            r"(Tomcat/[\d\.]+)",
        ]
        for pat in patterns:
            m = re.search(pat, banner, re.IGNORECASE)
            if m:
                return m.group(1).strip()
        # generic server header
        m = re.search(r"Server:\s*([^\r\n]+)", banner, re.IGNORECASE)
        if m:
            return m.group(1).strip()
        return None

# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 5 ── OS Fingerprinting
# ═════════════════════════════════════════════════════════════════════════════
class OSFingerprint:
    def ttl_guess(self, host: str) -> Optional[str]:
        try:
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "2", str(host)],
                capture_output=True, text=True, timeout=4
            )
            out = result.stdout + result.stderr
            m = re.search(r"ttl[=\s]+(\d+)", out, re.IGNORECASE)
            if m:
                ttl = int(m.group(1))
                if ttl <= 64:   return "Linux/Unix (TTL≤64)"
                if ttl <= 128:  return "Windows (TTL≤128)"
                if ttl <= 255:  return "Cisco/Network device (TTL≤255)"
        except Exception:
            pass
        return None

    def banner_guess(self, banners: Dict[int, str]) -> Optional[str]:
        combined = " ".join(str(v) for v in banners.values()).lower()
        if "windows" in combined or "microsoft" in combined or "iis" in combined:
            return "Windows"
        if "ubuntu" in combined:  return "Linux/Ubuntu"
        if "debian" in combined:  return "Linux/Debian"
        if "centos" in combined:  return "Linux/CentOS"
        if "fedora" in combined:  return "Linux/Fedora"
        if "freebsd" in combined: return "FreeBSD"
        if "linux" in combined:   return "Linux"
        if "cisco" in combined:   return "Cisco IOS"
        if "juniper" in combined: return "Juniper"
        return None

    def fingerprint(self, host: str, banners: Dict[int, str]) -> str:
        ttl  = self.ttl_guess(host)
        bnr  = self.banner_guess(banners)
        if bnr:
            return f"{bnr}" + (f" [{ttl}]" if ttl else "")
        return ttl or "Unknown"

# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 6 ── SMB Enumeration
# ═════════════════════════════════════════════════════════════════════════════
class SMBEnum:
    """Lightweight SMB probe using raw sockets (no impacket required)."""

    # Minimal SMB negotiate request
    _NEG_REQ = bytes.fromhex(
        "00000054"                       # NetBIOS length
        "ff534d4272000000001843c800000000000000000000000000000000fffe00000000"
        "31006d00026c4d20322e3030320002534d4220322e3030320002"
        "4e54204c4d20302e31320002"
        "4e54204c4e20312e300002"
        "4e54204c4e20322e31000200000000"
    )

    def probe(self, host: str, timeout: float = 3.0) -> Dict:
        result = {"open": False, "info": {}}
        try:
            with socket.create_connection((host, 445), timeout=timeout) as s:
                result["open"] = True
                try:
                    s.sendall(self._NEG_REQ)
                    data = s.recv(4096)
                    if data and len(data) > 4:
                        result["info"]["raw_response_len"] = len(data)
                        # Check for SMB1 vs SMB2
                        if b"\xffSMB" in data:
                            result["info"]["dialect"] = "SMBv1 (UNSAFE)"
                        elif b"\xfeSMB" in data:
                            result["info"]["dialect"] = "SMBv2/3"
                        else:
                            result["info"]["dialect"] = "Unknown"
                except Exception:
                    pass
                # Try null session via enum4linux if available
                try:
                    r = subprocess.run(
                        ["enum4linux", "-a", host],
                        capture_output=True, text=True, timeout=20
                    )
                    out = r.stdout
                    # Extract workgroup
                    m = re.search(r"Workgroup\s*/\s*Domain\s*[:\s]+(\S+)", out, re.I)
                    if m: result["info"]["workgroup"] = m.group(1)
                    # OS
                    m = re.search(r"OS=([^\s,]+)", out)
                    if m: result["info"]["os"] = m.group(1)
                    # Shares
                    shares = re.findall(r"Sharename\s+Type\s+Comment[^\n]*\n((?:\s+\S.*\n)*)", out)
                    if shares: result["info"]["shares"] = shares[0].strip()
                except FileNotFoundError:
                    # enum4linux not available, that's fine
                    pass
        except Exception:
            pass
        return result

# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 7 ── HTTP Title Grabbing
# ═════════════════════════════════════════════════════════════════════════════
class HTTPTitle:
    def grab(self, host: str, port: int, timeout: float = 4.0) -> Dict:
        result = {"title": None, "server": None, "status": None,
                  "headers": {}, "redirect": None}
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{host}:{port}/"

        if HAS_REQUESTS:
            try:
                r = requests.get(url, timeout=timeout, verify=False,
                                 allow_redirects=True,
                                 headers={"User-Agent": "sxan/1.0"})
                result["status"] = r.status_code
                result["server"] = r.headers.get("Server", "")
                result["headers"] = dict(r.headers)
                if r.url != url:
                    result["redirect"] = r.url
                m = re.search(r"<title[^>]*>([^<]+)</title>", r.text, re.I)
                if m:
                    result["title"] = m.group(1).strip()
                return result
            except Exception:
                pass

        # Fallback: raw socket
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as raw:
                if port in (443, 8443):
                    s = ctx.wrap_socket(raw, server_hostname=host)
                else:
                    s = raw
                req = (f"GET / HTTP/1.1\r\nHost: {host}\r\n"
                       f"User-Agent: sxan/1.0\r\nConnection: close\r\n\r\n")
                s.sendall(req.encode())
                data = b""
                while len(data) < 8192:
                    chunk = s.recv(2048)
                    if not chunk: break
                    data += chunk
            text = data.decode("utf-8", errors="replace")
            m = re.search(r"HTTP/[\d\.]+ (\d+)", text)
            if m: result["status"] = int(m.group(1))
            m = re.search(r"\r\nServer:\s*([^\r\n]+)", text, re.I)
            if m: result["server"] = m.group(1).strip()
            m = re.search(r"<title[^>]*>([^<]+)</title>", text, re.I)
            if m: result["title"] = m.group(1).strip()
        except Exception:
            pass
        return result

# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 8 ── SSL/TLS Inspection
# ═════════════════════════════════════════════════════════════════════════════
class SSLInspector:
    WEAK_CIPHERS = [
        "RC4", "DES", "3DES", "MD5", "EXPORT", "NULL", "ANON",
        "ADH", "AECDH", "PSK", "SRP"
    ]

    def inspect(self, host: str, port: int, timeout: float = 5.0) -> Dict:
        result = {
            "enabled": False, "version": None, "cipher": None,
            "cert_subject": None, "cert_issuer": None,
            "cert_expiry": None, "cert_expired": False,
            "cert_self_signed": False, "weak_cipher": False,
            "protocol_issues": [], "san": []
        }
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            # Try to get cert info
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as s:
                    result["enabled"] = True
                    result["version"] = s.version()
                    result["cipher"]  = s.cipher()[0] if s.cipher() else None

                    cert = s.getpeercert()
                    if cert:
                        subj = dict(x[0] for x in cert.get("subject", []))
                        issr = dict(x[0] for x in cert.get("issuer", []))
                        result["cert_subject"] = subj.get("commonName", str(subj))
                        result["cert_issuer"]  = issr.get("commonName", str(issr))

                        # expiry
                        nb = cert.get("notAfter", "")
                        if nb:
                            try:
                                exp = datetime.strptime(nb, "%b %d %H:%M:%S %Y %Z")
                                result["cert_expiry"] = exp.strftime("%Y-%m-%d")
                                result["cert_expired"] = exp < datetime.utcnow()
                            except Exception:
                                result["cert_expiry"] = nb

                        # self-signed
                        if result["cert_subject"] == result["cert_issuer"]:
                            result["cert_self_signed"] = True

                        # SANs
                        sans = cert.get("subjectAltName", [])
                        result["san"] = [v for _, v in sans]

                    # Protocol checks
                    ver = result["version"] or ""
                    if "TLSv1" == ver or "SSLv3" in ver or "SSLv2" in ver:
                        result["protocol_issues"].append(f"Outdated protocol: {ver}")
                    if "TLSv1.1" == ver:
                        result["protocol_issues"].append("TLS 1.1 deprecated")

                    # Weak cipher
                    ciph = (result["cipher"] or "").upper()
                    if any(w in ciph for w in self.WEAK_CIPHERS):
                        result["weak_cipher"] = True

        except ssl.SSLError as e:
            result["ssl_error"] = str(e)
        except Exception:
            pass
        return result

# ═════════════════════════════════════════════════════════════════════════════
#  MODULE 9 ── Vulnerability Scanner
# ═════════════════════════════════════════════════════════════════════════════
class VulnScanner:
    def check_banner(self, banner: Optional[str]) -> List[str]:
        if not banner:
            return []
        found = []
        for sig, cve in VULN_SIGNATURES.items():
            if sig.lower() in banner.lower():
                found.append(cve)
        return found

    def check_open_services(self, open_ports: List[int]) -> List[str]:
        warnings = []
        dangerous = {
            23: "Telnet open – credentials transmitted in plaintext",
            21: "FTP open – check for anonymous login / plaintext creds",
            69: "TFTP open – unauthenticated UDP file transfer",
            161:"SNMP open – check for default community strings (public/private)",
            512:"rexec open – remote execution without encryption",
            513:"rlogin open – unauthenticated remote login",
            514:"rsh open – remote shell, no encryption",
            1099:"Java RMI – potential deserialization RCE",
            4444:"Metasploit listener or backdoor port open",
            6379:"Redis open – check for unauthenticated access",
            9200:"Elasticsearch open – check for unauthenticated access",
            27017:"MongoDB open – check for unauthenticated access",
            11211:"Memcached open – potential amplification / data leak",
            2375:"Docker API open – unauthenticated container management",
            5984:"CouchDB open – check for Futon admin panel",
        }
        for p, msg in dangerous.items():
            if p in open_ports:
                warnings.append(msg)
        return warnings

    def check_http_headers(self, headers: Dict) -> List[str]:
        issues = []
        missing = []
        security_headers = [
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-XSS-Protection",
            "Referrer-Policy",
        ]
        for h in security_headers:
            if h.lower() not in {k.lower() for k in headers.keys()}:
                missing.append(h)
        if missing:
            issues.append(f"Missing security headers: {', '.join(missing)}")

        # X-Powered-By leaks tech info
        for k, v in headers.items():
            if "x-powered-by" in k.lower():
                issues.append(f"Technology exposed via header: {k}: {v}")

        return issues

# ═════════════════════════════════════════════════════════════════════════════
#  RESULTS PRINTER
# ═════════════════════════════════════════════════════════════════════════════
class ResultPrinter:
    def print_host(self, host: str, data: Dict):
        head(f"Results for {C.WHITE}{host}")

        # OS
        if data.get("os"):
            ok(f"OS Fingerprint : {C.WHITE}{data['os']}")

        # Open ports
        ports = data.get("open_ports", [])
        if not ports:
            warn("No open ports found")
            return

        print(f"\n  {'PORT':<8} {'STATE':<8} {'SERVICE':<16} {'VERSION'}")
        print(f"  {'─'*8} {'─'*8} {'─'*16} {'─'*30}")
        for p in ports:
            svc = data["services"].get(p, "unknown")
            ver = data["versions"].get(p) or ""
            state_col = C.GREEN + "open" + C.RESET
            print(f"  {str(p)+'/'+'tcp':<8} {state_col:<20} {svc:<16} {C.DIM}{ver[:50]}{C.RESET}")

        # SMB
        smb = data.get("smb", {})
        if smb.get("open"):
            print()
            ok(f"SMB (445) open")
            si = smb.get("info", {})
            for k, v in si.items():
                if k == "dialect" and "SMBv1" in v:
                    sec(f"SMB dialect: {v} — disable SMBv1 immediately!")
                else:
                    info(f"  SMB {k}: {v}")

        # HTTP titles
        http_data = data.get("http", {})
        if http_data:
            print()
            ok("HTTP Results:")
            for port, h in http_data.items():
                title  = h.get("title") or "(no title)"
                status = h.get("status") or "?"
                server = h.get("server") or ""
                redir  = h.get("redirect") or ""
                status_col = C.GREEN if str(status).startswith("2") else C.YELLOW
                print(f"    [{status_col}{status}{C.RESET}] :{port} - {C.WHITE}{title}{C.RESET}"
                      + (f"  [{server}]" if server else "")
                      + (f"  → {redir}" if redir else ""))

        # SSL
        ssl_data = data.get("ssl", {})
        if ssl_data:
            print()
            ok("SSL/TLS Results:")
            for port, s in ssl_data.items():
                if not s.get("enabled"):
                    continue
                ver   = s.get("version", "?")
                ciph  = s.get("cipher", "?")
                subj  = s.get("cert_subject", "?")
                issr  = s.get("cert_issuer", "?")
                exp   = s.get("cert_expiry", "?")
                expired = s.get("cert_expired", False)
                self_s  = s.get("cert_self_signed", False)
                weak    = s.get("weak_cipher", False)

                print(f"    Port {port}: {C.WHITE}{ver}{C.RESET} / {ciph}")
                print(f"    Cert Subject : {subj}")
                print(f"    Cert Issuer  : {issr}")
                exp_col = C.RED if expired else C.GREEN
                print(f"    Cert Expiry  : {exp_col}{exp}{C.RESET}"
                      + (f" {C.RED}[EXPIRED!]{C.RESET}" if expired else ""))
                if self_s:
                    sec(f"Port {port}: Self-signed certificate!")
                if weak:
                    sec(f"Port {port}: Weak cipher detected: {ciph}")
                for issue in s.get("protocol_issues", []):
                    sec(f"Port {port}: {issue}")
                if s.get("san"):
                    info(f"  SANs: {', '.join(s['san'][:5])}")

        # Vulnerabilities
        vulns = data.get("vulns", [])
        if vulns:
            print()
            print(f"  {C.RED}{C.BOLD}⚠  POTENTIAL VULNERABILITIES DETECTED:{C.RESET}")
            for v in vulns:
                sec(v)
        else:
            print()
            ok("No known vulnerability signatures matched.")

    def save_json(self, results: Dict, path: str):
        with open(path, "w") as f:
            json.dump(results, f, indent=2, default=str)
        ok(f"Results saved → {C.WHITE}{path}")

    def save_txt(self, results: Dict, path: str):
        lines = [f"sxan scan report – {datetime.now()}\n"]
        for host, data in results.items():
            lines.append(f"\n{'='*60}\nHost: {host}\n{'='*60}")
            lines.append(f"OS: {data.get('os','Unknown')}")
            lines.append(f"Open ports: {data.get('open_ports', [])}")
            for v in data.get("vulns", []):
                lines.append(f"[VULN] {v}")
        with open(path, "w") as f:
            f.write("\n".join(lines))
        ok(f"Report saved → {C.WHITE}{path}")

# ═════════════════════════════════════════════════════════════════════════════
#  SCAN ENGINE
# ═════════════════════════════════════════════════════════════════════════════
class ScanEngine:
    def __init__(self, args):
        self.args    = args
        self.disc    = HostDiscovery()
        self.ps      = PortScanner()
        self.bg      = BannerGrabber()
        self.se      = ServiceEnum()
        self.osf     = OSFingerprint()
        self.smb     = SMBEnum()
        self.http    = HTTPTitle()
        self.ssl     = SSLInspector()
        self.vs      = VulnScanner()
        self.printer = ResultPrinter()
        self.results = {}

    def _get_ports(self):
        if self.args.ports == "common":
            return COMMON_PORTS
        if self.args.ports == "all":
            return list(range(1, 65536))
        try:
            return [int(p.strip()) for p in self.args.ports.split(",")]
        except ValueError:
            err("Invalid port specification. Using common ports.")
            return COMMON_PORTS

    def scan_host(self, host: str):
        host_data = {
            "open_ports": [], "services": {}, "versions": {},
            "banners": {}, "os": None, "smb": {}, "http": {},
            "ssl": {}, "vulns": []
        }
        ports = self._get_ports()
        t0 = time.time()

        # ── port scan ──
        info(f"Port scanning {C.WHITE}{host}{C.RESET} ({len(ports)} ports)…")
        open_ports = self.ps.scan_host(
            host, ports,
            threads=self.args.threads,
            timeout=self.args.timeout
        )
        host_data["open_ports"] = open_ports
        info(f"Found {C.WHITE}{len(open_ports)}{C.RESET} open port(s) on {host}")

        if not open_ports:
            self.results[host] = host_data
            self.printer.print_host(host, host_data)
            return

        # ── banner grab + service/version ──
        info("Grabbing banners and enumerating services…")
        for p in open_ports:
            banner = self.bg.grab(host, p, timeout=self.args.timeout * 2)
            host_data["banners"][p] = banner
            host_data["services"][p] = self.se.identify(p, banner)
            ver = self.se.extract_version(banner)
            if ver:
                host_data["versions"][p] = ver
            # check banner vulns
            if banner:
                host_data["vulns"] += self.vs.check_banner(banner)

        # ── OS fingerprint ──
        if not self.args.no_os:
            info("OS fingerprinting…")
            host_data["os"] = self.osf.fingerprint(host, host_data["banners"])

        # ── SMB ──
        if 445 in open_ports and not self.args.no_smb:
            info("Enumerating SMB…")
            host_data["smb"] = self.smb.probe(host, timeout=self.args.timeout * 2)

        # ── HTTP title ──
        http_ports = [p for p in open_ports
                      if p in (80,443,8000,8008,8080,8081,8443,8888,3000,4848,7001,9090,10000)]
        if http_ports and not self.args.no_http:
            info("Grabbing HTTP titles…")
            for p in http_ports:
                h = self.http.grab(host, p, timeout=self.args.timeout * 2)
                host_data["http"][p] = h
                if h.get("headers"):
                    host_data["vulns"] += self.vs.check_http_headers(h["headers"])
                # server header vuln check
                sv = h.get("server") or ""
                host_data["vulns"] += self.vs.check_banner(sv)

        # ── SSL/TLS ──
        ssl_ports = [p for p in open_ports
                     if p in (443, 8443, 465, 993, 995, 636, 8080) or
                        host_data["services"].get(p, "").upper() in ("HTTPS","IMAPS","POP3S","SMTPS","LDAPS")]
        if ssl_ports and not self.args.no_ssl:
            info("Inspecting SSL/TLS…")
            for p in ssl_ports:
                host_data["ssl"][p] = self.ssl.inspect(host, p, timeout=self.args.timeout * 2)

        # ── dangerous open service warnings ──
        host_data["vulns"] += self.vs.check_open_services(open_ports)

        # deduplicate
        host_data["vulns"] = list(dict.fromkeys(host_data["vulns"]))

        elapsed = round(time.time() - t0, 1)
        info(f"Scan completed in {elapsed}s")

        self.results[host] = host_data
        self.printer.print_host(host, host_data)

    def run(self):
        target = self.args.target
        t_start = time.time()

        # ── host discovery ──
        if "/" in target or self.args.discovery:
            head(f"Host Discovery – {target}")
            info("Sweeping for live hosts…")
            hosts = self.disc.discover_range(
                target,
                threads=self.args.threads,
                timeout=self.args.timeout
            )
            if not hosts:
                err("No live hosts found.")
                return
            ok(f"Discovered {len(hosts)} live host(s)\n")
        else:
            hosts = [target]

        # ── scan each host ──
        for host in hosts:
            self.scan_host(host)

        # ── output ──
        if self.args.output:
            ext = os.path.splitext(self.args.output)[1].lower()
            if ext == ".json":
                self.printer.save_json(self.results, self.args.output)
            else:
                self.printer.save_txt(self.results, self.args.output)

        total = round(time.time() - t_start, 1)
        print(f"\n  {C.DIM}Total elapsed: {total}s | Hosts scanned: {len(hosts)}{C.RESET}\n")

# ═════════════════════════════════════════════════════════════════════════════
#  CLI
# ═════════════════════════════════════════════════════════════════════════════
def parse_args():
    p = argparse.ArgumentParser(
        prog="sxan",
        description="sxan – Advanced Automated Network & Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 sxan.py 192.168.1.1
  python3 sxan.py 192.168.1.0/24
  python3 sxan.py 192.168.1.1 -p 22,80,443,3306
  python3 sxan.py 192.168.1.1 -p common --threads 200
  python3 sxan.py 192.168.1.1 -o report.json
  python3 sxan.py 10.0.0.0/24 --discovery -o results.txt
        """
    )
    p.add_argument("target", help="Target IP, hostname, or CIDR range")
    p.add_argument("-p","--ports",    default="common",
                   help="Ports: 'common' (default), 'all', or comma-separated list")
    p.add_argument("-t","--threads",  type=int, default=100,
                   help="Number of threads (default: 100)")
    p.add_argument("-T","--timeout",  type=float, default=1.0,
                   help="Socket timeout in seconds (default: 1.0)")
    p.add_argument("-o","--output",   help="Save report to file (.json or .txt)")
    p.add_argument("--discovery",     action="store_true",
                   help="Force host discovery even for single targets")
    p.add_argument("--no-os",         action="store_true",  help="Skip OS fingerprinting")
    p.add_argument("--no-smb",        action="store_true",  help="Skip SMB enumeration")
    p.add_argument("--no-http",       action="store_true",  help="Skip HTTP title grabbing")
    p.add_argument("--no-ssl",        action="store_true",  help="Skip SSL/TLS inspection")
    return p.parse_args()

def main():
    banner()
    if os.geteuid() != 0:
        warn("Running without root – ICMP ping may be limited; TCP probes will still work.\n")
    args = parse_args()
    engine = ScanEngine(args)
    try:
        engine.run()
    except KeyboardInterrupt:
        print(f"\n\n  {C.YELLOW}[!] Scan interrupted by user.{C.RESET}\n")
        sys.exit(0)

if __name__ == "__main__":
    main()
