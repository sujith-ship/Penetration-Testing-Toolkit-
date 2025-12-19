import asyncio
import socket
import argparse
import sys
import time
import re
import ipaddress
import json
import os
import platform
import subprocess
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Tuple, Optional, Callable, Any
import signal
import hashlib
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor
from collections import Counter, defaultdict
import random
import ssl
import logging

# Rich imports for enhanced UI
from rich.console import Console
from rich.table import Table
from rich.live import Live
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn, TimeElapsedColumn, SpinnerColumn, TaskProgressColumn
from rich.text import Text
from rich import box
from rich.layout import Layout
from rich.columns import Columns
from rich.align import Align
from rich.syntax import Syntax
from rich.logging import RichHandler

# Try to import Scapy for advanced scanning (optional)
try:
    from scapy.all import *
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.packet import Packet
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# Setup logging
logging.basicConfig(
    level=logging.WARNING,
    format="%(message)s",
    datefmt="[%X]",
    handlers=[RichHandler(rich_tracebacks=True)]
)
logger = logging.getLogger("fastscan")

# Global configuration
CONFIG_DIR = Path.home() / ".fastscan"
SERVICE_DB_FILE = CONFIG_DIR / "services.json"
SCRIPT_DIR = CONFIG_DIR / "scripts"
LOG_FILE = CONFIG_DIR / "scan.log"

@dataclass
class ScanResult:
    """Enhanced result structure"""
    target: str
    port: int
    protocol: str
    state: str
    service: str
    version: str
    banner: str
    description: str
    status: str
    timestamp: str
    os_guess: str = ""
    script_results: Dict[str, Any] = None
    response_time: float = 0.0
    cert_info: Dict[str, Any] = None
   
    def to_dict(self):
        return {
            "target": self.target,
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "service": self.service,
            "version": self.version,
            "banner": self.banner,
            "description": self.description,
            "status": self.status,
            "timestamp": self.timestamp,
            "os_guess": self.os_guess,
            "script_results": self.script_results or {},
            "response_time": self.response_time,
            "cert_info": self.cert_info or {}
        }

class ServiceDBBuilder:
    """Automatic service database builder"""
   
    def __init__(self):
        self.services = {}
        self.sources_used = []
       
    def load_nmap_services(self, file_path: str = "/usr/share/nmap/nmap-services") -> bool:
        """Parse nmap-services file"""
        try:
            if not os.path.exists(file_path):
                # Try common alternative locations
                alt_paths = [
                    "/usr/local/share/nmap/nmap-services",
                    "/opt/local/share/nmap/nmap-services",
                    "/usr/share/nmap/nmap-services"
                ]
                for alt_path in alt_paths:
                    if os.path.exists(alt_path):
                        file_path = alt_path
                        break
                else:
                    return False
                   
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        parts = line.split()
                        if len(parts) >= 3:
                            service_info = parts[0].split('/')
                            if len(service_info) == 2:
                                name = service_info[0]
                                port_proto = service_info[1].split('\t')[0]
                                try:
                                    port = int(parts[1])
                                    proto = port_proto.lower()
                                    freq = float(parts[2]) if len(parts) > 2 else 0.0
                                    description = ' '.join(parts[3:]) if len(parts) > 3 else ""
                                   
                                    if proto in ['tcp', 'udp']:
                                        key = port
                                        if key not in self.services or freq > self.services[key].get('frequency', 0):
                                            self.services[key] = {
                                                'name': name,
                                                'description': description,
                                                'protocol': proto,
                                                'frequency': freq
                                            }
                                except (ValueError, IndexError):
                                    continue
            self.sources_used.append(f"nmap-services: {file_path}")
            return True
        except Exception as e:
            logger.warning(f"Failed to load nmap services: {e}")
            return False
   
    def load_etc_services(self) -> bool:
        """Parse /etc/services file"""
        try:
            if not os.path.exists("/etc/services"):
                return False
               
            with open("/etc/services", 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        parts = re.split(r'\s+', line, 2)
                        if len(parts) >= 2:
                            name = parts[0]
                            port_proto = parts[1].split('/')
                            if len(port_proto) == 2:
                                try:
                                    port = int(port_proto[0])
                                    proto = port_proto[1].lower()
                                    description = parts[2] if len(parts) > 2 else ""
                                   
                                    if proto in ['tcp', 'udp']:
                                        key = port
                                        # Only add if not already present from nmap (higher quality)
                                        if key not in self.services:
                                            self.services[key] = {
                                                'name': name,
                                                'description': description,
                                                'protocol': proto,
                                                'frequency': 0.0
                                            }
                                except (ValueError, IndexError):
                                    continue
            self.sources_used.append("etc_services: /etc/services")
            return True
        except Exception as e:
            logger.warning(f"Failed to load /etc/services: {e}")
            return False
   
    def fallback_system_lookup(self, ports_to_lookup: List[int] = None):
        """Fallback to system socket.getservbyport"""
        try:
            ports = ports_to_lookup or range(1, 10000)
            for port in ports:
                if port not in self.services:
                    try:
                        for proto in ['tcp', 'udp']:
                            try:
                                service_name = socket.getservbyport(port, proto)
                                self.services[port] = {
                                    'name': service_name,
                                    'description': f"System {proto.upper()} service",
                                    'protocol': proto,
                                    'frequency': 0.0
                                }
                                break
                            except OSError:
                                continue
                    except OSError:
                        continue
            self.sources_used.append("system_lookup: socket.getservbyport")
        except Exception as e:
            logger.warning(f"System service lookup failed: {e}")

    def _enhance_service_coverage(self):
        """Add missing common services to the database"""
        enhanced_services = {
            23: {"name": "telnet", "description": "Telnet Remote Login", "protocol": "tcp", "frequency": 0.5},
            25: {"name": "smtp", "description": "Simple Mail Transfer Protocol", "protocol": "tcp", "frequency": 0.7},
            53: {"name": "domain", "description": "DNS Service", "protocol": "tcp", "frequency": 0.9},
            69: {"name": "tftp", "description": "Trivial FTP", "protocol": "udp", "frequency": 0.3},
            111: {"name": "rpcbind", "description": "RPC Port Mapper", "protocol": "tcp", "frequency": 0.4},
            135: {"name": "msrpc", "description": "Microsoft RPC", "protocol": "tcp", "frequency": 0.5},
            139: {"name": "netbios-ssn", "description": "NetBIOS Session Service", "protocol": "tcp", "frequency": 0.6},
            143: {"name": "imap", "description": "Internet Message Access Protocol", "protocol": "tcp", "frequency": 0.4},
            161: {"name": "snmp", "description": "Simple Network Management Protocol", "protocol": "udp", "frequency": 0.5},
            162: {"name": "snmptrap", "description": "SNMP Trap", "protocol": "udp", "frequency": 0.3},
            389: {"name": "ldap", "description": "Lightweight Directory Access Protocol", "protocol": "tcp", "frequency": 0.5},
            445: {"name": "microsoft-ds", "description": "Microsoft Directory Services", "protocol": "tcp", "frequency": 0.6},
            514: {"name": "syslog", "description": "System Logging Protocol", "protocol": "udp", "frequency": 0.3},
            587: {"name": "submission", "description": "SMTP Submission", "protocol": "tcp", "frequency": 0.3},
            636: {"name": "ldaps", "description": "LDAP over SSL", "protocol": "tcp", "frequency": 0.3},
            993: {"name": "imaps", "description": "IMAP over SSL", "protocol": "tcp", "frequency": 0.3},
            995: {"name": "pop3s", "description": "POP3 over SSL", "protocol": "tcp", "frequency": 0.3},
            1433: {"name": "ms-sql-s", "description": "Microsoft SQL Server", "protocol": "tcp", "frequency": 0.4},
            1521: {"name": "oracle", "description": "Oracle Database", "protocol": "tcp", "frequency": 0.3},
            1723: {"name": "pptp", "description": "Point-to-Point Tunneling Protocol", "protocol": "tcp", "frequency": 0.3},
            2049: {"name": "nfs", "description": "Network File System", "protocol": "tcp", "frequency": 0.4},
            3306: {"name": "mysql", "description": "MySQL Database", "protocol": "tcp", "frequency": 0.6},
            3389: {"name": "ms-wbt-server", "description": "Remote Desktop Protocol", "protocol": "tcp", "frequency": 0.5},
            5432: {"name": "postgresql", "description": "PostgreSQL Database", "protocol": "tcp", "frequency": 0.4},
            5900: {"name": "vnc", "description": "Virtual Network Computing", "protocol": "tcp", "frequency": 0.3},
            6379: {"name": "redis", "description": "Redis Database", "protocol": "tcp", "frequency": 0.3},
            27017: {"name": "mongodb", "description": "MongoDB Database", "protocol": "tcp", "frequency": 0.3},
            5000: {"name": "upnp", "description": "Universal Plug and Play", "protocol": "tcp", "frequency": 0.3},
            8000: {"name": "http-alt", "description": "Alternative HTTP", "protocol": "tcp", "frequency": 0.4},
            8080: {"name": "http-proxy", "description": "HTTP Proxy", "protocol": "tcp", "frequency": 0.5},
            8443: {"name": "https-alt", "description": "Alternative HTTPS", "protocol": "tcp", "frequency": 0.4},
            9000: {"name": "cslistener", "description": "Cassandra Listener", "protocol": "tcp", "frequency": 0.3},
            9200: {"name": "elasticsearch", "description": "Elasticsearch", "protocol": "tcp", "frequency": 0.3},
            11211: {"name": "memcache", "description": "Memcached", "protocol": "tcp", "frequency": 0.3},
        }
       
        for port, info in enhanced_services.items():
            if port not in self.services:
                self.services[port] = info
   
    def build_database(self, refresh: bool = False) -> Dict:
        """Build comprehensive service database"""
        if SERVICE_DB_FILE.exists() and not refresh:
            try:
                with open(SERVICE_DB_FILE, 'r') as f:
                    cached_data = json.load(f)
                    if 'services' in cached_data:
                        self.services = cached_data['services']
                        self.sources_used = cached_data.get('sources_used', [])
                        logger.info(f"Loaded service database from cache with {len(self.services)} services")
                        return self.services
            except Exception as e:
                logger.warning(f"Failed to load cached service database: {e}")
       
        # Build from multiple sources
        self.services = {}
        self.sources_used = []
       
        # Try nmap-services first (highest quality)
        nmap_loaded = self.load_nmap_services()
       
        # Fall back to /etc/services
        if not nmap_loaded:
            self.load_etc_services()
       
        # Final fallback to system lookup
        self.fallback_system_lookup()

        # Enhance service coverage for common ports
        self._enhance_service_coverage()
       
        # Ensure common ports are covered
        common_ports = self._get_common_ports_fallback()
        for port, info in common_ports.items():
            if port not in self.services:
                self.services[port] = info
       
        # Cache the results
        self._cache_database()
       
        logger.info(f"Built service database with {len(self.services)} services from {len(self.sources_used)} sources")
        return self.services
   
    def _get_common_ports_fallback(self) -> Dict:
        """Fallback common ports database"""
        return {
            7: {"name": "echo", "description": "Echo Service", "protocol": "tcp", "frequency": 0.1},
            20: {"name": "ftp-data", "description": "FTP Data Transfer", "protocol": "tcp", "frequency": 0.4},
            21: {"name": "ftp", "description": "File Transfer Protocol", "protocol": "tcp", "frequency": 0.8},
            22: {"name": "ssh", "description": "Secure Shell", "protocol": "tcp", "frequency": 0.9},
            23: {"name": "telnet", "description": "Telnet Remote Login", "protocol": "tcp", "frequency": 0.5},
            25: {"name": "smtp", "description": "Simple Mail Transfer Protocol", "protocol": "tcp", "frequency": 0.7},
            53: {"name": "domain", "description": "DNS Service", "protocol": "tcp", "frequency": 0.9},
            67: {"name": "dhcps", "description": "DHCP Server", "protocol": "udp", "frequency": 0.4},
            68: {"name": "dhcpc", "description": "DHCP Client", "protocol": "udp", "frequency": 0.4},
            80: {"name": "http", "description": "HTTP Web Server", "protocol": "tcp", "frequency": 1.0},
            110: {"name": "pop3", "description": "Post Office Protocol v3", "protocol": "tcp", "frequency": 0.4},
            123: {"name": "ntp", "description": "Network Time Protocol", "protocol": "udp", "frequency": 0.5},
            135: {"name": "msrpc", "description": "Microsoft RPC", "protocol": "tcp", "frequency": 0.5},
            139: {"name": "netbios-ssn", "description": "NetBIOS Session Service", "protocol": "tcp", "frequency": 0.6},
            143: {"name": "imap", "description": "Internet Message Access Protocol", "protocol": "tcp", "frequency": 0.4},
            443: {"name": "https", "description": "HTTP Secure (TLS/SSL)", "protocol": "tcp", "frequency": 0.9},
            445: {"name": "microsoft-ds", "description": "Microsoft Directory Services", "protocol": "tcp", "frequency": 0.6},
            993: {"name": "imaps", "description": "IMAP over SSL", "protocol": "tcp", "frequency": 0.3},
            995: {"name": "pop3s", "description": "POP3 over SSL", "protocol": "tcp", "frequency": 0.3},
            1433: {"name": "ms-sql-s", "description": "Microsoft SQL Server", "protocol": "tcp", "frequency": 0.4},
            1521: {"name": "oracle", "description": "Oracle Database", "protocol": "tcp", "frequency": 0.3},
            3306: {"name": "mysql", "description": "MySQL Database", "protocol": "tcp", "frequency": 0.6},
            3389: {"name": "rdp", "description": "Remote Desktop Protocol", "protocol": "tcp", "frequency": 0.5},
            5432: {"name": "postgresql", "description": "PostgreSQL Database", "protocol": "tcp", "frequency": 0.4},
            5900: {"name": "vnc", "description": "Virtual Network Computing", "protocol": "tcp", "frequency": 0.3},
        }
   
    def _cache_database(self):
        """Cache the built database"""
        try:
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            cache_data = {
                'services': self.services,
                'sources_used': self.sources_used,
                'timestamp': datetime.now().isoformat(),
                'version': '2.0'
            }
            with open(SERVICE_DB_FILE, 'w') as f:
                json.dump(cache_data, f, indent=2)
            logger.info(f"Cached service database to {SERVICE_DB_FILE}")
        except Exception as e:
            logger.error(f"Failed to cache service database: {e}")

class ScriptEngine:
    """NSE-like plugin loader and executor"""
   
    def __init__(self, script_dir: Path = None):
        self.script_dir = script_dir or SCRIPT_DIR
        self.scripts = {}
        self.load_scripts()
   
    def load_scripts(self):
        """Load available scripts"""
        try:
            if not self.script_dir.exists():
                self.script_dir.mkdir(parents=True, exist_ok=True)
                self._create_default_scripts()
           
            for script_file in self.script_dir.glob("*.py"):
                try:
                    script_name = script_file.stem
                    with open(script_file, 'r', encoding='utf-8') as f:
                        script_code = f.read()
                   
                    # Simple script validation
                    if "def probe(" in script_code and "def run(" in script_code:
                        self.scripts[script_name] = {
                            'file': script_file,
                            'code': script_code
                        }
                        logger.debug(f"Loaded script: {script_name}")
                except Exception as e:
                    logger.warning(f"Failed to load script {script_file}: {e}")
                    continue
                   
            logger.info(f"Loaded {len(self.scripts)} scripts")
        except Exception as e:
            logger.error(f"Failed to load scripts: {e}")
   
    def _create_default_scripts(self):
        """Create default scripts if none exist"""
        default_scripts = {
            "http-title": """
import re
import asyncio

def probe(port, protocol):
    return protocol == "tcp" and port in [80, 443, 8080, 8443, 8000, 3000, 5000]

async def run(target, port, protocol, banner):
    try:
        ssl_context = None
        if port in [443, 8443]:
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
           
        reader, writer = await asyncio.open_connection(target, port, ssl=ssl_context)
        request = f"GET / HTTP/1.1\\r\\nHost: {target}\\r\\nUser-Agent: FastScan/2.0\\r\\nAccept: */*\\r\\nConnection: close\\r\\n\\r\\n"
        writer.write(request.encode())
        await writer.drain()
       
        data = await asyncio.wait_for(reader.read(4096), timeout=5.0)
        writer.close()
        await writer.wait_closed()
       
        text = data.decode('utf-8', errors='ignore')
       
        results = {}
       
        # Extract title
        title_match = re.search(r'<title>(.*?)</title>', text, re.IGNORECASE | re.DOTALL)
        if title_match:
            results["http_title"] = title_match.group(1).strip()
           
        # Extract server header
        server_match = re.search(r'Server:\\s*([^\\r\\n]+)', text, re.IGNORECASE)
        if server_match:
            results["server"] = server_match.group(1).strip()
           
        # Check for common web frameworks
        if "X-Powered-By" in text:
            powered_match = re.search(r'X-Powered-By:\\s*([^\\r\\n]+)', text, re.IGNORECASE)
            if powered_match:
                results["powered_by"] = powered_match.group(1).strip()
               
        return results
    except Exception as e:
        return {"error": str(e)}
""",
            "ssh-banner": """
def probe(port, protocol):
    return protocol == "tcp" and port == 22

async def run(target, port, protocol, banner):
    try:
        reader, writer = await asyncio.open_connection(target, port)
        banner_data = await asyncio.wait_for(reader.read(1024), timeout=3.0)
        writer.close()
        await writer.wait_closed()
       
        ssh_banner = banner_data.decode('utf-8', errors='ignore').strip()
        if ssh_banner:
            return {
                "ssh_banner": ssh_banner,
                "banner_length": len(ssh_banner)
            }
        return {}
    except Exception as e:
        return {"error": str(e)}
""",
            "ftp-anon": """
def probe(port, protocol):
    return protocol == "tcp" and port == 21

async def run(target, port, protocol, banner):
    try:
        reader, writer = await asyncio.open_connection(target, port)
        banner_data = await asyncio.wait_for(reader.read(1024), timeout=3.0)
       
        # Check if anonymous login is allowed
        writer.write(b"USER anonymous\\r\\n")
        await writer.drain()
        user_resp = await asyncio.wait_for(reader.read(1024), timeout=3.0)
       
        writer.write(b"PASS anonymous@example.com\\r\\n")
        await writer.drain()
        pass_resp = await asyncio.wait_for(reader.read(1024), timeout=3.0)
       
        writer.write(b"QUIT\\r\\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()
       
        user_text = user_resp.decode('utf-8', errors='ignore')
        pass_text = pass_resp.decode('utf-8', errors='ignore')
       
        anonymous_allowed = "230" in pass_text
        banner_text = banner_data.decode('utf-8', errors='ignore').strip()
       
        results = {
            "banner": banner_text,
            "anonymous_login": anonymous_allowed
        }
       
        if anonymous_allowed:
            results["access"] = "Anonymous login allowed"
        else:
            results["access"] = "Anonymous login denied"
           
        return results
    except Exception as e:
        return {"error": str(e)}
""",
            "ssl-cert": """
import ssl
import asyncio
from datetime import datetime

def probe(port, protocol):
    return protocol == "tcp" and port in [443, 8443, 993, 995, 465, 636]

async def run(target, port, protocol, banner):
    try:
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
       
        reader, writer = await asyncio.open_connection(target, port, ssl=ssl_context)
        cert = writer.get_extra_info('ssl_object').getpeercert()
        writer.close()
        await writer.wait_closed()
       
        if cert:
            results = {
                "ssl_cert_found": True,
                "subject": dict(x[0] for x in cert.get('subject', [])),
                "issuer": dict(x[0] for x in cert.get('issuer', [])),
                "not_before": cert.get('notBefore', ''),
                "not_after": cert.get('notAfter', ''),
            }
           
            # Calculate days until expiration
            if cert.get('notAfter'):
                expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_until_expiry = (expiry_date - datetime.now()).days
                results["days_until_expiry"] = days_until_expiry
               
            return results
        else:
            return {"ssl_cert_found": False}
    except Exception as e:
        return {"error": str(e)}
"""
        }
       
        for name, code in default_scripts.items():
            script_file = self.script_dir / f"{name}.py"
            try:
                with open(script_file, 'w', encoding='utf-8') as f:
                    f.write(code.strip())
                logger.debug(f"Created default script: {name}")
            except Exception as e:
                logger.error(f"Failed to create script {name}: {e}")
   
    async def execute_script(self, script_name: str, target: str, port: int, protocol: str, banner: str) -> Dict:
        """Execute a specific script"""
        if script_name not in self.scripts:
            return {}
       
        try:
            # Dynamic script execution with proper isolation
            script_globals = {
                're': re,
                'asyncio': asyncio,
                'socket': socket,
                'ssl': ssl,
                'datetime': datetime
            }
           
            # Execute the script code
            exec(self.scripts[script_name]['code'], script_globals)
           
            # Check if this script should run
            probe_func = script_globals.get('probe')
            if not probe_func or not probe_func(port, protocol):
                return {}
           
            # Execute the script with timeout
            run_func = script_globals.get('run')
            if run_func:
                result = await asyncio.wait_for(
                    run_func(target, port, protocol, banner),
                    timeout=10.0  # Script timeout
                )
                return result or {}
       
        except asyncio.TimeoutError:
            return {"error": "Script execution timeout"}
        except Exception as e:
            return {"error": str(e)}
       
        return {}
   
    async def run_all_applicable(self, target: str, port: int, protocol: str, banner: str) -> Dict:
        """Run all applicable scripts for a service"""
        results = {}
        for script_name in self.scripts:
            try:
                script_result = await self.execute_script(script_name, target, port, protocol, banner)
                if script_result:
                    results[script_name] = script_result
            except Exception as e:
                logger.warning(f"Script {script_name} failed: {e}")
                continue
        return results

class TargetResolver:
    """Handle target resolution including domains and CIDR ranges"""
   
    def __init__(self, console: Console):
        self.console = console
   
    def resolve_target(self, target: str) -> List[str]:
        """Resolve a target to IP addresses"""
        try:
            # Check if it's a CIDR range
            if '/' in target:
                return self.expand_cidr(target)
           
            # Check if it's an IP address
            try:
                ipaddress.ip_address(target)
                return [target]
            except ValueError:
                pass
           
            # It's a domain name, resolve to IP
            return self.resolve_domain(target)
           
        except Exception as e:
            self.console.print(f"[red]Error resolving target {target}: {e}[/red]")
            return []
   
    def expand_cidr(self, cidr: str) -> List[str]:
        """Expand CIDR notation to list of IPs"""
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            # Include network and broadcast addresses for completeness
            ips = [str(ip) for ip in network.hosts()]
           
            # Limit to reasonable number for demo purposes
            max_ips = 512  # Increased limit for better testing
            if len(ips) > max_ips:
                self.console.print(f"[yellow]Warning: CIDR range {cidr} contains {len(ips)} IPs. Limiting to first {max_ips} IPs.[/yellow]")
                ips = ips[:max_ips]
           
            logger.info(f"Expanded CIDR {cidr} to {len(ips)} IPs")
            return ips
        except ValueError as e:
            self.console.print(f"[red]Invalid CIDR notation {cidr}: {e}[/red]")
            return []
   
    def resolve_domain(self, domain: str) -> List[str]:
        """Resolve domain name to IP addresses"""
        try:
            self.console.print(f"[yellow]Resolving domain: {domain}[/yellow]")
            ips = []
            # Get all address info for the domain
            addr_info = socket.getaddrinfo(domain, None)
            for family, type, proto, canonname, sockaddr in addr_info:
                ip = sockaddr[0]
                if ip not in ips:
                    ips.append(ip)
           
            if not ips:
                self.console.print(f"[red]Could not resolve domain: {domain}[/red]")
                return []
           
            self.console.print(f"[green]Resolved {domain} to: {', '.join(ips)}[/green]")
            logger.info(f"Resolved domain {domain} to {ips}")
            return ips
           
        except socket.gaierror as e:
            self.console.print(f"[red]Could not resolve domain {domain}: {e}[/red]")
            return []
        except Exception as e:
            self.console.print(f"[red]Error resolving domain {domain}: {e}[/red]")
            return []

class EnhancedServiceDetector:
    """Enhanced service and version detection"""
   
    def __init__(self, service_db: Dict):
        self.service_db = service_db
        self.probes = self._initialize_probes()
   
    def _initialize_probes(self) -> Dict[int, bytes]:
        """Initialize enhanced service probes"""
        probes = {
            # SSH
            22: b"SSH-2.0-FastScan_Probe\r\n",
           
            # HTTP/HTTPS
            80: b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: FastScan/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            443: b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: FastScan/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            8080: b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: FastScan/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            8443: b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: FastScan/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            8000: b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: FastScan/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
           
            # FTP
            21: b"USER anonymous\r\n",
           
            # SMTP
            25: b"EHLO example.com\r\n",
            587: b"EHLO example.com\r\n",
           
            # POP3
            110: b"USER test\r\n",
           
            # IMAP
            143: b"a001 CAPABILITY\r\n",
           
            # Telnet
            23: b"\r\n",
           
            # MySQL
            3306: b"\x0a\x00\x00\x00\x85\xa6\xff\x01\x00\x00\x00\x00\x21\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
           
            # PostgreSQL
            5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
           
            # RDP
            3389: b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00",
           
            # VNC
            5900: b"RFB 003.003\n",
           
            # Redis
            6379: b"PING\r\n",
           
            # Memcached
            11211: b"version\r\n",
           
            # MongoDB
            27017: b"\x3a\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff\x13\x00\x00\x00\x10ismaster\x00\x01\x00\x00\x00\x00",
           
            # Elasticsearch
            9200: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
           
            # DNS (TCP)
            53: b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03",
           
            # DNS (UDP)
            5353: b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03",
           
            # SNMP (UDP)
            161: b"\x30\x26\x02\x01\x00\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x01\x00\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00",
           
            # NTP (UDP)
            123: b"\x1b" + b"\x00" * 47,
           
            # TFTP (UDP)
            69: b"\x00\x01test.txt\x00octet\x00",
        }
       
        logger.debug(f"Initialized {len(probes)} service probes")
        return probes
   
    def get_probe(self, port: int) -> bytes:
        """Get appropriate probe for port"""
        return self.probes.get(port, b"")
   
    def analyze_banner(self, port: int, banner: str) -> Tuple[str, str]:
        """Enhanced banner analysis with UDP support"""
        if not banner:
            service_info = self.service_db.get(port, {})
            return service_info.get("name", "unknown"), ""
       
        banner_lower = banner.lower()
       
        # UDP-specific services
        if port == 53:  # DNS
            if "bind" in banner_lower or "dns" in banner_lower:
                bind_match = re.search(r'BIND\s*([\d\.]+)', banner, re.IGNORECASE)
                version = f"BIND {bind_match.group(1)}" if bind_match else "BIND"
                return "domain", version
            return "domain", "DNS Service"
       
        elif port == 161:  # SNMP
            if "snmp" in banner_lower:
                return "snmp", "SNMP Service"
       
        elif port == 123:  # NTP
            if "ntp" in banner_lower:
                ntp_match = re.search(r'NTP\s*v?([\d\.]+)', banner, re.IGNORECASE)
                version = f"NTP {ntp_match.group(1)}" if ntp_match else "NTP"
                return "ntp", version
       
        elif port == 67 or port == 68:  # DHCP
            if "dhcp" in banner_lower:
                return "dhcp", "DHCP Service"
       
        elif port == 69:  # TFTP
            if "tftp" in banner_lower:
                return "tftp", "TFTP Service"
       
        elif port == 111:  # RPC
            if "rpc" in banner_lower:
                return "rpcbind", "RPC Port Mapper"
       
        elif port == 514:  # Syslog
            return "syslog", "Syslog Service"
       
        # SSH detection - improved
        if "ssh" in banner_lower or "openssh" in banner_lower:
            ssh_match = re.search(r'SSH-(\d+\.\d+)-([A-Za-z0-9_]+[\/]?[\d\.]*)', banner)
            if ssh_match:
                return "ssh", f"{ssh_match.group(1)}-{ssh_match.group(2)}"
            else:
                version_match = re.search(r'OpenSSH[_-]?([\d\.]+[a-z]*)', banner, re.IGNORECASE)
                if version_match:
                    return "ssh", f"OpenSSH {version_match.group(1)}"
                elif "SSH-2.0" in banner:
                    return "ssh", "SSH-2.0"
            return "ssh", "SSH Service"
       
        # HTTP/HTTPS detection - improved
        elif "http" in banner_lower or "server:" in banner_lower or "html" in banner_lower:
            service = "http" if port in [80, 8080, 8000] else "https"
           
            # Server version
            server_match = re.search(r'Server:\s*([^\r\n]+)', banner, re.IGNORECASE)
            if server_match:
                server_text = server_match.group(1).strip()
                # Extract version from server string
                if "apache" in server_text.lower():
                    apache_match = re.search(r'Apache/?\s*([\d\.]+)?', server_text, re.IGNORECASE)
                    version = apache_match.group(1) if apache_match else ""
                    return service, f"Apache{'' if not version else ' ' + version}"
                elif "nginx" in server_text.lower():
                    nginx_match = re.search(r'nginx/?\s*([\d\.]+)?', server_text, re.IGNORECASE)
                    version = nginx_match.group(1) if nginx_match else ""
                    return service, f"nginx{'' if not version else ' ' + version}"
                elif "microsoft-iis" in server_text.lower() or "iis" in server_text.lower():
                    iis_match = re.search(r'IIS/?\s*([\d\.]+)?', server_text, re.IGNORECASE)
                    version = iis_match.group(1) if iis_match else ""
                    return service, f"IIS{'' if not version else ' ' + version}"
                else:
                    return service, server_text
           
            # Check for common web server patterns
            if "apache" in banner_lower:
                apache_match = re.search(r'Apache[/\s]?([\d\.]+)?', banner, re.IGNORECASE)
                version = apache_match.group(1) if apache_match else ""
                return service, f"Apache{'' if not version else ' ' + version}"
           
            if "nginx" in banner_lower:
                nginx_match = re.search(r'nginx[/\s]?([\d\.]+)?', banner, re.IGNORECASE)
                version = nginx_match.group(1) if nginx_match else ""
                return service, f"nginx{'' if not version else ' ' + version}"
           
            return service, "Web Server"
       
        # FTP detection - improved
        elif "ftp" in banner_lower or banner.startswith("220"):
            if "vsftpd" in banner_lower:
                vsftpd_match = re.search(r'vsFTPd\s*([\d\.]+)', banner, re.IGNORECASE)
                version = f"vsFTPd {vsftpd_match.group(1)}" if vsftpd_match else "vsFTPd"
                return "ftp", version
            elif "proftpd" in banner_lower:
                proftpd_match = re.search(r'ProFTPD\s*([\d\.]+)', banner, re.IGNORECASE)
                version = f"ProFTPD {proftpd_match.group(1)}" if proftpd_match else "ProFTPD"
                return "ftp", version
            elif "pure-ftpd" in banner_lower:
                return "ftp", "Pure-FTPd"
            else:
                # Extract version from FTP banner
                ftp_match = re.search(r'\(([^)]+)\)', banner)
                if ftp_match:
                    return "ftp", ftp_match.group(1)
            return "ftp", "FTP Service"
       
        # SMTP detection - improved
        elif "smtp" in banner_lower or (banner.startswith("220") and "esmtp" in banner_lower):
            if "postfix" in banner_lower:
                return "smtp", "Postfix"
            elif "exim" in banner_lower:
                exim_match = re.search(r'Exim\s*([\d\.]+)', banner, re.IGNORECASE)
                version = f"Exim {exim_match.group(1)}" if exim_match else "Exim"
                return "smtp", version
            elif "sendmail" in banner_lower:
                return "smtp", "Sendmail"
            elif "microsoft esmtp" in banner_lower:
                return "smtp", "Microsoft ESMTP"
            elif "esmtp" in banner_lower:
                return "smtp", "ESMTP"
            return "smtp", "SMTP Service"
       
        # MySQL detection - improved
        elif "mysql" in banner_lower:
            mysql_match = re.search(r'([\d\.]+)\s*-\s*MySQL', banner, re.IGNORECASE)
            if mysql_match:
                return "mysql", f"MySQL {mysql_match.group(1)}"
            return "mysql", "MySQL"
       
        # PostgreSQL detection
        elif "postgresql" in banner_lower:
            pg_match = re.search(r'PostgreSQL\s*([\d\.]+)', banner, re.IGNORECASE)
            if pg_match:
                return "postgresql", f"PostgreSQL {pg_match.group(1)}"
            return "postgresql", "PostgreSQL"
       
        # RPC detection
        elif "rpc" in banner_lower and port == 111:
            return "rpcbind", "RPC Port Mapper"
       
        # SMB detection
        elif port in [139, 445] and ("samba" in banner_lower or "netbios" in banner_lower):
            return "netbios-ssn", "Samba" if "samba" in banner_lower else "NetBIOS"
       
        # VNC detection
        elif "vnc" in banner_lower or "rfb" in banner_lower:
            if "rfb" in banner_lower:
                rfb_match = re.search(r'RFB\s*([\d\.]+)', banner, re.IGNORECASE)
                version = f"RFB {rfb_match.group(1)}" if rfb_match else "RFB"
                return "vnc", version
            return "vnc", "VNC Server"
       
        # DNS detection
        elif port == 53:
            return "domain", "DNS Service"
       
        # Telnet detection
        elif port == 23:
            return "telnet", "Telnet Service"
       
        # Generic service fallback based on port
        service_info = self.service_db.get(port, {})
        service_name = service_info.get("name", "unknown")
       
        # If we have a service name from database but no version, use the service name
        if service_name != "unknown" and not banner.strip():
            return service_name, service_info.get("description", "")
       
        return service_name, ""

class CIDRProgressTracker:
    """Track progress for CIDR range scanning"""
   
    def __init__(self, console: Console):
        self.console = console
        self.target_progress = {}
        self.completed_targets = set()
        self.total_targets = 0
        self.start_time = time.time()
   
    def initialize_targets(self, targets: List[str]):
        """Initialize progress tracking for all targets"""
        self.total_targets = len(targets)
        for target in targets:
            self.target_progress[target] = {
                'scanned_ports': 0,
                'total_ports': 0,
                'open_ports': 0,
                'start_time': None,
                'status': 'pending'
            }
   
    def update_target_progress(self, target: str, scanned_ports: int, total_ports: int, open_ports: int):
        """Update progress for a specific target"""
        if target in self.target_progress:
            self.target_progress[target]['scanned_ports'] = scanned_ports
            self.target_progress[target]['total_ports'] = total_ports
            self.target_progress[target]['open_ports'] = open_ports
            self.target_progress[target]['status'] = 'scanning'
           
            if scanned_ports >= total_ports and total_ports > 0:
                self.target_progress[target]['status'] = 'completed'
                self.completed_targets.add(target)
   
    def get_progress_summary(self) -> Dict[str, Any]:
        """Get overall progress summary"""
        completed = len(self.completed_targets)
        scanning = len([t for t in self.target_progress.values() if t['status'] == 'scanning'])
        pending = self.total_targets - completed - scanning
       
        total_open_ports = sum(t['open_ports'] for t in self.target_progress.values())
        total_scanned_ports = sum(t['scanned_ports'] for t in self.target_progress.values())
        total_ports_to_scan = sum(t['total_ports'] for t in self.target_progress.values())
       
        elapsed_time = time.time() - self.start_time
       
        if total_scanned_ports > 0 and elapsed_time > 0:
            scan_rate = total_scanned_ports / elapsed_time
        else:
            scan_rate = 0
       
        return {
            'completed_targets': completed,
            'scanning_targets': scanning,
            'pending_targets': pending,
            'total_targets': self.total_targets,
            'total_open_ports': total_open_ports,
            'total_scanned_ports': total_scanned_ports,
            'total_ports_to_scan': total_ports_to_scan,
            'elapsed_time': elapsed_time,
            'scan_rate': scan_rate,
            'completion_percentage': (completed / self.total_targets * 100) if self.total_targets > 0 else 0
        }

class PortScanner:
    def __init__(self, target: str, ports: List[int], scan_type: str = "connect",
                 udp: bool = False, output_file: str = None, json_output: bool = False,
                 rate_limit: int = 0, cidr: str = None, timeout: float = 2.0,
                 max_concurrency: int = 500, run_scripts: bool = False,
                 refresh_db: bool = False, show_filtered: bool = False,
                 log_level: str = "WARNING"):
       
        # Configure logging
        logging.getLogger("fastscan").setLevel(getattr(logging, log_level.upper()))
       
        self.target = target
        self.ports = sorted(ports)
        self.scan_type = scan_type
        self.udp = udp
        self.output_file = output_file
        self.json_output = json_output
        self.rate_limit = rate_limit
        self.cidr = cidr
        self.timeout = timeout
        self.max_concurrency = max_concurrency
        self.run_scripts = run_scripts
        self.show_filtered = show_filtered
       
        # Initialize components
        self.service_db_builder = ServiceDBBuilder()
        self.service_db = self.service_db_builder.build_database(refresh_db)
        self.script_engine = ScriptEngine() if run_scripts else None
        self.target_resolver = TargetResolver(Console())
        self.service_detector = EnhancedServiceDetector(self.service_db)
       
        self.targets = self._expand_targets()
       
        # Check if this is a CIDR range scan
        self.is_cidr_scan = len(self.targets) > 1 and (cidr or ('/' in target if target else False))
       
        # CIDR progress tracking (only for CIDR scans)
        if self.is_cidr_scan:
            self.cidr_tracker = CIDRProgressTracker(Console())
            self.cidr_tracker.initialize_targets(self.targets)
       
        # Results tracking
        self.results: List[ScanResult] = []
        self.start_time = None
        self.open_ports = 0
        self.closed_ports = 0
        self.filtered_ports = 0
        self.scanned_ports = 0
        self.total_ports = len(ports) * len(self.targets)
        self.is_scanning = True
        self.scan_complete = False
        self.lock = asyncio.Lock()
       
        # Per-target counters (for CIDR display)
        self.target_counters = {target: {'scanned': 0, 'open': 0} for target in self.targets}
       
        # OS detection cache - OPTIMIZED: Global cache for all scans
        self.os_cache = {}  # target -> os_guess
        self.os_detection_in_progress = set()  # Targets currently being scanned for OS
       
        # Rich console
        self.console = Console()
       
        # Display management
        self.display_results = []
        self.table_needs_refresh = False
       
        # Queues for two-tier architecture
        self.tier2_queue = asyncio.Queue()
        self.tier2_active = 0
       
        # JSON output streaming
        self.json_writer = None
        if json_output and output_file:
            self._init_json_output()
       
        # Progress tracking
        self.progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(bar_width=40),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TextColumn("•"),
            TextColumn("[green]Open: {task.fields[open_ports]}"),
            TextColumn("•"),
            TextColumn("Scanned: {task.completed}/{task.total}"),
            TextColumn("•"),
            TimeElapsedColumn(),
            expand=False
        )
       
        # Main scan task
        self.scan_task = self.progress.add_task(
            f"Port Scanning",
            total=self.total_ports,
            open_ports=0
        )
       
        # Signal handling
        self._setup_signal_handlers()
       
        logger.info(f"PortScanner initialized: targets={len(self.targets)}, ports={len(self.ports)}, type={scan_type}")
   
    def _setup_signal_handlers(self):
        """Setup proper signal handlers for graceful shutdown"""
        def signal_handler(sig, frame):
            print(f"\n[!] Received interrupt signal (Ctrl+C), stopping scan...")
            self.stop_scan()
            # Force exit after a short delay
            import threading
            def force_exit():
                time.sleep(2)
                os._exit(1)
            threading.Thread(target=force_exit, daemon=True).start()
       
        signal.signal(signal.SIGINT, signal_handler)
   
    def _init_json_output(self):
        """Initialize JSON output for incremental writing"""
        try:
            # Write initial JSON structure
            initial_data = {
                "scan_info": {
                    "targets": self.targets,
                    "protocol": "UDP" if self.udp else "TCP",
                    "scan_type": self.scan_type,
                    "ports_scanned": len(self.ports),
                    "timestamp": datetime.now().isoformat(),
                    "version": "FASTSCAN 2.1",
                    "show_filtered": self.show_filtered
                },
                "results": []
            }
            with open(self.output_file, 'w') as f:
                json.dump(initial_data, f)
                f.write('\n')  # Newline for incremental appends
            logger.info(f"Initialized JSON output file: {self.output_file}")
        except Exception as e:
            self.console.print(f"[red]Error initializing JSON output: {e}[/red]")
            logger.error(f"Failed to initialize JSON output: {e}")
   
    def _append_json_result(self, result: ScanResult):
        """Append a single result to JSON output"""
        if not self.json_output or not self.output_file:
            return
       
        try:
            with open(self.output_file, 'a') as f:
                # Append result as a single line
                f.write(json.dumps(result.to_dict()) + '\n')
        except Exception as e:
            self.console.print(f"[red]Error writing JSON result: {e}[/red]")
            logger.error(f"Failed to write JSON result: {e}")
   
    def _expand_targets(self) -> List[str]:
        """Expand targets including domains and CIDR ranges"""
        targets = []
       
        if self.cidr:
            # Handle CIDR range
            cidr_targets = self.target_resolver.expand_cidr(self.cidr)
            targets.extend(cidr_targets)
       
        if self.target and self.target != "cidr_scan":
            # Handle single target (could be domain or IP)
            resolved_targets = self.target_resolver.resolve_target(self.target)
            targets.extend(resolved_targets)
       
        # Remove duplicates
        unique_targets = list(set(targets))
       
        if not unique_targets:
            self.console.print("[red]No valid targets to scan![/red]")
            logger.error("No valid targets found after expansion")
            sys.exit(1)
       
        logger.info(f"Expanded to {len(unique_targets)} unique targets")
        return unique_targets
   
    def check_privileges(self):
        """Check if we have necessary privileges for SYN scan"""
        if self.scan_type == "syn" and not SCAPY_AVAILABLE:
            self.console.print("[red]SYN scan requires Scapy library. Falling back to TCP connect scan.[/red]")
            logger.warning("Scapy not available, falling back to connect scan")
            self.scan_type = "connect"
       
        if self.scan_type == "syn" and os.geteuid() != 0:
            self.console.print("[red]SYN scan requires root privileges. Falling back to TCP connect scan.[/red]")
            logger.warning("Not running as root, falling back to connect scan")
            self.scan_type = "connect"
   
    def display_legal_advisory(self):
        """Display legal advisory without confirmation requirement"""
        advisory_text = """
[bold yellow]LEGAL ADVISORY:[/bold yellow]

This tool is for educational purposes and authorized security testing only.

• Only scan networks you own or have explicit written permission to test
• Unauthorized scanning may violate local and international laws
• You are solely responsible for how you use this tool

By proceeding, you acknowledge that you understand these responsibilities.
"""
       
        self.console.print(Panel(advisory_text, title="LEGAL NOTICE", border_style="yellow"))
        logger.info("Displayed legal advisory")
   
    async def tcp_connect_scan(self, target: str, port: int) -> Optional[ScanResult]:
        """TCP connect scan implementation"""
        start_time = time.time()
        try:
            async with asyncio.timeout(self.timeout):
                reader, writer = await asyncio.open_connection(target, port)
                response_time = time.time() - start_time
               
                # Try to get initial banner
                banner = ""
                try:
                    initial_data = await asyncio.wait_for(reader.read(1024), timeout=1.0)
                    if initial_data:
                        banner = initial_data.decode('utf-8', errors='ignore').strip()
                except (asyncio.TimeoutError, Exception):
                    pass
               
                writer.close()
                await writer.wait_closed()
               
                result = self.create_initial_result(target, port, "open")
                if banner:
                    result.banner = banner
                result.response_time = response_time
                logger.debug(f"TCP connect scan: {target}:{port} - OPEN (response_time: {response_time:.3f}s)")
                return result
               
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError) as e:
            logger.debug(f"TCP connect scan: {target}:{port} - CLOSED/FILTERED ({type(e).__name__})")
            return None
        except Exception as e:
            logger.warning(f"TCP connect scan error for {target}:{port}: {e}")
            return None
   
    async def tcp_syn_scan(self, target: str, port: int) -> Optional[ScanResult]:
        """TCP SYN scan using Scapy"""
        if not SCAPY_AVAILABLE:
            return await self.tcp_connect_scan(target, port)
       
        start_time = time.time()
        try:
            # Create SYN packet with random source port
            src_port = random.randint(1024, 65535)
            ip_packet = IP(dst=target)
            tcp_packet = TCP(dport=port, sport=src_port, flags="S", seq=random.randint(1000, 9000))
            packet = ip_packet / tcp_packet
           
            # Send and receive with timeout
            response = await asyncio.wait_for(
                asyncio.get_event_loop().run_in_executor(
                    None,
                    lambda: sr1(packet, timeout=self.timeout, verbose=0, retry=1)
                ),
                timeout=self.timeout + 1
            )
           
            response_time = time.time() - start_time
           
            if response and response.haslayer(TCP):
                tcp_layer = response.getlayer(TCP)
                if tcp_layer.flags == 0x12:  # SYN-ACK
                    # Send RST to close connection
                    rst_packet = IP(dst=target)/TCP(dport=port, sport=src_port, flags="R", seq=tcp_layer.ack)
                    send(rst_packet, verbose=0)
                    result = self.create_initial_result(target, port, "open")
                    result.response_time = response_time
                    logger.debug(f"TCP SYN scan: {target}:{port} - OPEN (response_time: {response_time:.3f}s)")
                    return result
                elif tcp_layer.flags == 0x14:  # RST-ACK
                    logger.debug(f"TCP SYN scan: {target}:{port} - CLOSED")
                    return None  # Closed
           
            logger.debug(f"TCP SYN scan: {target}:{port} - FILTERED/NO_RESPONSE")
            return None
           
        except Exception as e:
            logger.warning(f"TCP SYN scan error for {target}:{port}: {e}")
            return await self.tcp_connect_scan(target, port)
   
    async def udp_scan(self, target: str, port: int) -> Optional[ScanResult]:
        """Enhanced UDP scanning implementation"""
        start_time = time.time()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3.0)  # Longer timeout for UDP
           
            # Send empty probe
            probe = b"\x00" * 8
            sock.sendto(probe, (target, port))
           
            try:
                data, addr = sock.recvfrom(1024)
                response_time = time.time() - start_time
                if data:
                    # Received response - port is open
                    sock.close()
                    result = self.create_initial_result(target, port, "open")
                    banner = data.decode('utf-8', errors='ignore').strip()
                    if banner:
                        result.banner = banner
                    result.response_time = response_time
                    logger.debug(f"UDP scan: {target}:{port} - OPEN (response_time: {response_time:.3f}s)")
                    return result
                   
            except socket.timeout:
                # No response - could be open|filtered or closed
                response_time = time.time() - start_time
                if self.show_filtered:
                    result = self.create_initial_result(target, port, "filtered")
                    result.response_time = response_time
                    logger.debug(f"UDP scan: {target}:{port} - FILTERED (response_time: {response_time:.3f}s)")
                    return result
                else:
                    logger.debug(f"UDP scan: {target}:{port} - FILTERED/CLOSED")
                    return None
            except ConnectionRefusedError:
                # Connection refused - port is closed
                sock.close()
                logger.debug(f"UDP scan: {target}:{port} - CLOSED")
                return None
               
            sock.close()
           
        except Exception as e:
            logger.warning(f"UDP scan error for {target}:{port}: {e}")
            return None
       
        return None
   
    def create_initial_result(self, target: str, port: int, state: str) -> ScanResult:
        """Create initial result structure"""
        protocol = "udp" if self.udp else "tcp"
       
        # Use enhanced service database lookup
        service_info = self.service_db.get(port, {
            "name": "unknown",
            "description": "Service detection pending",
            "protocol": protocol
        })
       
        # For common ports, provide better default names
        if service_info["name"] == "unknown":
            common_services = {
                21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
                80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
                139: "netbios-ssn", 143: "imap", 443: "https", 445: "microsoft-ds",
                993: "imaps", 995: "pop3s", 1723: "pptp", 3306: "mysql",
                3389: "rdp", 5900: "vnc", 8080: "http-proxy", 8443: "https-alt"
            }
            if port in common_services:
                service_info["name"] = common_services[port]
                service_info["description"] = f"{common_services[port]} service"
       
        return ScanResult(
            target=target,
            port=port,
            protocol=protocol,
            state=state,
            service=service_info["name"],
            version="",
            banner="",
            description=service_info["description"],
            status="discovered",
            timestamp=datetime.now().isoformat(),
            response_time=0.0
        )
   
    async def tier1_port_scan(self, target: str, port: int) -> Optional[ScanResult]:
        """Tier 1: Rapid port discovery"""
        if not self.is_scanning:
            return None
           
        try:
            if self.rate_limit > 0:
                await asyncio.sleep(1.0 / self.rate_limit)
               
            if self.udp:
                return await self.udp_scan(target, port)
            else:
                if self.scan_type == "syn":
                    return await self.tcp_syn_scan(target, port)
                else:
                    return await self.tcp_connect_scan(target, port)
                   
        except Exception as e:
            logger.warning(f"Tier1 scan error for {target}:{port}: {e}")
            return None
   
    async def os_detection(self, target: str) -> str:
        """Enhanced OS detection using multiple techniques"""
        # First try TCP-based OS detection
        os_guess = await self.tcp_os_detection(target)
        if os_guess != "Unknown OS":
            return os_guess
       
        # If TCP fails, try UDP-based detection
        return await self.udp_os_detection(target)
   
    async def tcp_os_detection(self, target: str) -> str:
        """TCP-based OS detection"""
        if not SCAPY_AVAILABLE:
            return await self.fast_os_detection(target)
       
        try:
            os_guesses = []
           
            # Try multiple ports for better detection
            test_ports = [80, 22, 443, 21, 135]
           
            for port in test_ports:
                try:
                    ip_packet = IP(dst=target)
                    tcp_packet = TCP(dport=port, flags="S", seq=random.randint(1000, 9000))
                    packet = ip_packet / tcp_packet
                   
                    response = await asyncio.wait_for(
                        asyncio.get_event_loop().run_in_executor(
                            None,
                            lambda: sr1(packet, timeout=1.0, verbose=0)
                        ),
                        timeout=2.0
                    )
                   
                    if response and response.haslayer(IP) and response.haslayer(TCP):
                        ttl = response[IP].ttl
                        window_size = response[TCP].window
                       
                        # Enhanced OS fingerprinting based on TTL and window size
                        if ttl <= 64:
                            if window_size == 5840:
                                os_guesses.append("Linux 2.4/2.6")
                            elif window_size == 5720:
                                os_guesses.append("Google Linux")
                            elif window_size == 65535:
                                os_guesses.append("FreeBSD")
                            elif window_size == 16384:
                                os_guesses.append("Linux (Ubuntu/Debian)")
                            else:
                                os_guesses.append("Linux/Unix")
                        elif ttl <= 128:
                            if window_size == 8192:
                                os_guesses.append("Windows Server")
                            elif window_size == 64240:
                                os_guesses.append("Windows 10/11")
                            elif window_size == 65535:
                                os_guesses.append("Windows 7/8/10")
                            elif window_size == 16384:
                                os_guesses.append("Windows XP")
                            else:
                                os_guesses.append("Windows")
                        elif ttl <= 255:
                            os_guesses.append("Cisco/IOS")
                           
                        # If we got a good guess, break early
                        if os_guesses and ("Windows" in os_guesses[-1] or "Linux" in os_guesses[-1]):
                            break
                           
                except Exception:
                    continue
           
            # Return the most common guess or fallback
            if os_guesses:
                # Count occurrences and return most common
                counter = Counter(os_guesses)
                result = counter.most_common(1)[0][0]
                logger.debug(f"OS detection for {target}: {result}")
                return result
               
        except Exception as e:
            logger.warning(f"TCP OS detection failed for {target}: {e}")
       
        return await self.fast_os_detection(target)

    async def udp_os_detection(self, target: str) -> str:
        """UDP-based OS detection using service responses"""
        try:
            # Try common UDP services that might reveal OS info
            udp_ports = [53, 161, 123, 137]  # DNS, SNMP, NTP, NetBIOS
           
            for port in udp_ports:
                try:
                    result = await self.udp_scan(target, port)
                    if result and result.state == "open":
                        # Analyze the service response for OS hints
                        if port == 53:  # DNS
                            # BIND is typically on Linux/Unix
                            if "bind" in result.banner.lower():
                                return "Linux/Unix"
                        elif port == 123:  # NTP
                            # NTP service often reveals OS
                            return "Linux/Unix"  # Most NTP servers are Unix-based
                        elif port == 137:  # NetBIOS
                            # NetBIOS often indicates Windows
                            return "Windows"
                except Exception:
                    continue
        except Exception as e:
            logger.warning(f"UDP OS detection failed for {target}: {e}")
       
        return "Unknown OS"

    async def fast_os_detection(self, target: str) -> str:
        """Fast OS detection using service banners"""
        try:
            # Try to detect OS based on common service banners
            test_ports = [22, 80, 443, 21, 25]
           
            for port in test_ports:
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(target, port),
                        timeout=2.0
                    )
                   
                    # Read initial banner
                    try:
                        banner_data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
                        if banner_data:
                            banner = banner_data.decode('utf-8', errors='ignore').lower()
                           
                            # Linux indicators
                            if any(indicator in banner for indicator in ['ubuntu', 'debian', 'centos', 'red hat', 'openssh', 'vsftpd', 'samba', 'postfix', 'exim']):
                                writer.close()
                                await writer.wait_closed()
                                return "Linux/Unix"
                           
                            # Windows indicators
                            if any(indicator in banner for indicator in ['microsoft', 'iis', 'windows', 'msftpd', 'exchange']):
                                writer.close()
                                await writer.wait_closed()
                                return "Windows"
                               
                    except asyncio.TimeoutError:
                        pass
                       
                    writer.close()
                    await writer.wait_closed()
                   
                except Exception:
                    continue
           
            return "Unknown OS"
           
        except Exception as e:
            logger.warning(f"Fast OS detection failed for {target}: {e}")
            return "Unknown OS"
   
    async def detect_port_details(self, target: str, port: int, protocol: str) -> Tuple[str, str, str]:
        """Enhanced service version detection with multiple techniques"""
        banner = ""
        service_name = "unknown"
        version = ""
       
        try:
            if protocol == "tcp":
                banner, service_name, version = await self.enhanced_tcp_service_detection(target, port)
            else:
                banner, service_name, version = await self.enhanced_udp_service_detection(target, port)
        except Exception as e:
            logger.warning(f"Service detection error for {target}:{port}: {e}")
       
        return banner, service_name, version
   
    async def enhanced_tcp_service_detection(self, target: str, port: int) -> Tuple[str, str, str]:
        """Enhanced TCP service detection with multiple probes and analysis"""
        banner = ""
        service_name = "unknown"
        version = ""
       
        # Try multiple connection attempts with different approaches
        for attempt in range(2):  # Reduced to 2 attempts for speed
            try:
                # Handle SSL/TLS ports
                ssl_context = None
                if port in [443, 8443, 993, 995, 465]:
                    ssl_context = ssl.create_default_context()
                    ssl_context.check_hostname = False
                    ssl_context.verify_mode = ssl.CERT_NONE
               
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(target, port, ssl=ssl_context),
                    timeout=self.timeout
                )
               
                # Method 1: Wait for immediate banner (longer timeout for first read)
                try:
                    initial_data = await asyncio.wait_for(reader.read(4096), timeout=3.0)
                    if initial_data:
                        banner_text = initial_data.decode('utf-8', errors='ignore').strip()
                        if banner_text:
                            banner = banner_text
                            service_name, version = self.service_detector.analyze_banner(port, banner)
                           
                            # If we got good detection, break early
                            if service_name != "unknown" and version:
                                writer.close()
                                await writer.wait_closed()
                                return banner, service_name, version
                except asyncio.TimeoutError:
                    pass
               
                # Method 2: Send protocol-specific probe only if we didn't get good detection
                if service_name == "unknown" or not version:
                    probe = self.service_detector.get_probe(port)
                    if probe:
                        try:
                            writer.write(probe)
                            await writer.drain()
                           
                            probe_data = await asyncio.wait_for(reader.read(4096), timeout=2.0)
                            if probe_data:
                                probe_banner = probe_data.decode('utf-8', errors='ignore').strip()
                                if probe_banner:
                                    # Combine banners if we have both
                                    if banner and probe_banner not in banner:
                                        banner += "\n" + probe_banner
                                    elif not banner:
                                        banner = probe_banner
                                   
                                    probe_service, probe_version = self.service_detector.analyze_banner(port, banner)
                                    if probe_service != "unknown":
                                        service_name = probe_service
                                        if probe_version:
                                            version = probe_version
                        except asyncio.TimeoutError:
                            pass
               
                writer.close()
                await writer.wait_closed()
               
                # If we have any useful information, break
                if service_name != "unknown" or banner:
                    break
                   
            except Exception:
                if attempt < 1:  # Try again if not last attempt
                    await asyncio.sleep(0.1)
                    continue
                else:
                    break
       
        # Final fallback to service database with better logic
        if service_name == "unknown":
            service_info = self.service_db.get(port, {})
            service_name = service_info.get("name", "unknown")
            if service_name != "unknown" and not version:
                version = service_info.get("description", f"{service_name} service")
       
        logger.debug(f"Service detection for {target}:{port} - {service_name} {version}")
        return banner, service_name, version
   
    async def enhanced_udp_service_detection(self, target: str, port: int) -> Tuple[str, str, str]:
        """Enhanced UDP service version detection with retries"""
        banner = ""
        service_name = "unknown"
        version = ""
       
        for attempt in range(2):  # Two attempts for UDP
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(3.0)  # Longer timeout for UDP
               
                # Get appropriate probe for the port
                probe = self.service_detector.get_probe(port)
                if not probe:
                    # Default probes for common UDP services
                    if port == 53:  # DNS
                        probe = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03"
                    elif port == 161:  # SNMP
                        probe = b"\x30\x26\x02\x01\x00\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x01\x00\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"
                    elif port == 123:  # NTP
                        probe = b"\x1b" + b"\x00" * 47
                    elif port == 69:  # TFTP
                        probe = b"\x00\x01test.txt\x00octet\x00"
                    else:
                        probe = b"\x00" * 8  # Generic probe
               
                sock.sendto(probe, (target, port))
               
                try:
                    data, addr = sock.recvfrom(1024)
                    if data:
                        banner = data.decode('utf-8', errors='ignore').strip()
                        service_name, version = self.service_detector.analyze_banner(port, banner)
                       
                        # If we got good detection, break early
                        if service_name != "unknown":
                            break
                except socket.timeout:
                    # No response - try different probe or continue
                    pass
                except ConnectionRefusedError:
                    # Some systems may refuse UDP connections
                    break
                   
                sock.close()
               
            except Exception:
                if attempt < 1:
                    await asyncio.sleep(0.2)  # Wait before retry
                    continue
                else:
                    break
       
        # Final fallback to service database
        if service_name == "unknown":
            service_info = self.service_db.get(port, {})
            service_name = service_info.get("name", "unknown")
       
        logger.debug(f"UDP service detection for {target}:{port} - {service_name} {version}")
        return banner, service_name, version
   
    async def get_ssl_certificate_info(self, target: str, port: int) -> Dict[str, Any]:
        """Extract SSL certificate information"""
        try:
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
           
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target, port, ssl=ssl_context),
                timeout=5.0
            )
           
            ssl_socket = writer.get_extra_info('ssl_object')
            cert = ssl_socket.getpeercert()
           
            writer.close()
            await writer.wait_closed()
           
            if cert:
                cert_info = {
                    "subject": dict(x[0] for x in cert.get('subject', [])),
                    "issuer": dict(x[0] for x in cert.get('issuer', [])),
                    "not_before": cert.get('notBefore', ''),
                    "not_after": cert.get('notAfter', ''),
                    "version": cert.get('version', ''),
                }
               
                # Calculate days until expiration
                if cert.get('notAfter'):
                    expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_until_expiry = (expiry_date - datetime.now()).days
                    cert_info["days_until_expiry"] = days_until_expiry
                    cert_info["expired"] = days_until_expiry < 0
               
                return cert_info
               
        except Exception as e:
            logger.debug(f"SSL certificate extraction failed for {target}:{port}: {e}")
       
        return {}
   
    async def tier2_service_detection(self):
        """Tier 2: Service detection and enrichment"""
        while self.is_scanning or not self.tier2_queue.empty():
            try:
                result = await asyncio.wait_for(self.tier2_queue.get(), timeout=0.1)
               
                if result:
                    self.tier2_active += 1
                   
                    # Enhanced service detection
                    enriched_result = await self.enrich_service_details(result)
                   
                    # OPTIMIZED OS DETECTION: Only detect once per IP and apply to all ports
                    if enriched_result.target not in self.os_cache and enriched_result.target not in self.os_detection_in_progress:
                        self.os_detection_in_progress.add(enriched_result.target)
                        try:
                            os_guess = await self.os_detection(enriched_result.target)
                            self.os_cache[enriched_result.target] = os_guess
                            logger.info(f"OS detection completed for {enriched_result.target}: {os_guess}")
                           
                            # Apply OS detection to ALL existing results for this target
                            async with self.lock:
                                for existing_result in self.results:
                                    if existing_result.target == enriched_result.target:
                                        existing_result.os_guess = os_guess
                           
                            # Update display results as well
                            for display_result in self.display_results:
                                if display_result.target == enriched_result.target:
                                    display_result.os_guess = os_guess
                           
                            self.table_needs_refresh = True
                        except Exception as e:
                            logger.warning(f"OS detection failed for {enriched_result.target}: {e}")
                            self.os_cache[enriched_result.target] = "Unknown OS"
                        finally:
                            self.os_detection_in_progress.discard(enriched_result.target)
                   
                    # Apply cached OS detection to this result
                    enriched_result.os_guess = self.os_cache.get(enriched_result.target, "")
                   
                    # SSL certificate extraction for HTTPS ports
                    if enriched_result.port in [443, 8443, 993, 995, 465]:
                        cert_info = await self.get_ssl_certificate_info(enriched_result.target, enriched_result.port)
                        if cert_info:
                            enriched_result.cert_info = cert_info
                   
                    # Script execution if enabled
                    if self.run_scripts and self.script_engine:
                        script_results = await self.script_engine.run_all_applicable(
                            enriched_result.target,
                            enriched_result.port,
                            enriched_result.protocol,
                            enriched_result.banner
                        )
                        enriched_result.script_results = script_results
                   
                    await self.update_results(enriched_result)
                   
                    # Update display
                    async with self.lock:
                        self.display_results = [r for r in self.display_results
                                              if not (r.target == enriched_result.target and r.port == enriched_result.port)]
                        self.display_results.append(enriched_result)
                        self.table_needs_refresh = True
                   
                    # Write to JSON incrementally
                    self._append_json_result(enriched_result)
                   
                    self.tier2_active -= 1
                    self.tier2_queue.task_done()
                   
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.warning(f"Tier2 service detection error: {e}")
                if self.is_scanning:
                    self.tier2_active -= 1
                    self.tier2_queue.task_done()
                    continue
                else:
                    break
   
    async def enrich_service_details(self, result: ScanResult) -> ScanResult:
        """Enrich port information with service details"""
        if not self.is_scanning:
            return result
       
        # Get service details
        banner, service_name, version = await self.detect_port_details(
            result.target, result.port, result.protocol
        )
       
        # Update result
        if banner:
            clean_banner = self.clean_banner(banner)
            result.banner = clean_banner
       
        if service_name != "unknown":
            result.service = service_name
       
        if version:
            result.version = version
       
        # Update description
        if service_name != "unknown" and version:
            result.description = f"{service_name} {version}"
        elif service_name != "unknown":
            result.description = f"{service_name} service"
        else:
            service_info = self.service_db.get(result.port, {})
            result.description = service_info.get("description", "Unknown service")
       
        result.status = "enriched"
        result.timestamp = datetime.now().isoformat()
       
        return result
   
    def clean_banner(self, banner: str) -> str:
        """Clean banner by removing non-printable characters and limiting length"""
        if not banner:
            return ""
       
        # Remove non-printable characters but keep common whitespace
        cleaned = ''.join(char for char in banner if char.isprintable() or char in '\t\n\r')
       
        # Split into lines and clean each line
        lines = cleaned.split('\n')
        cleaned_lines = []
       
        for line in lines:
            # Remove excessive whitespace but keep structure
            cleaned_line = ' '.join(line.split())
            if cleaned_line.strip():
                cleaned_lines.append(cleaned_line)
       
        # Limit to 5 lines max, 200 chars per line
        final_lines = []
        total_chars = 0
       
        for line in cleaned_lines[:5]:
            if total_chars + len(line) > 500:  # Total limit
                break
            if len(line) > 200:
                line = line[:197] + "..."
            final_lines.append(line)
            total_chars += len(line)
       
        return '\n'.join(final_lines)
   
    async def update_results(self, result: ScanResult):
        """Update results list"""
        async with self.lock:
            # Check if port already exists
            existing_index = None
            for i, res in enumerate(self.results):
                if res.target == result.target and res.port == result.port:
                    existing_index = i
                    break
           
            if existing_index is not None:
                self.results[existing_index] = result
            else:
                self.results.append(result)
           
            # Update filtered ports counter
            if result.state == 'filtered':
                self.filtered_ports += 1
   
    async def run_scan(self):
        """Main scanning function"""
        self.start_time = time.time()
       
        # Display legal advisory (no confirmation required)
        self.display_legal_advisory()
        self.check_privileges()
       
        # Validate targets
        self.targets = self.validate_targets()
        if not self.targets:
            self.console.print("[red]No valid targets to scan![/red]")
            return
       
        # Update total ports after validation
        self.total_ports = len(self.ports) * len(self.targets)
        self.progress.update(self.scan_task, total=self.total_ports)
       
        # Display initial header with enhanced info
        scan_type_info = f"{self.scan_type.upper()} scan"
        if self.scan_type == "syn" and not SCAPY_AVAILABLE:
            scan_type_info += " (connect fallback)"
       
        # Choose display mode based on scan type
        if self.is_cidr_scan:
            self.console.print(Panel.fit(
                f"[bold]FASTSCAN v2.1 - CIDR Range Scanner[/bold]\n"
                f"Target Range: [cyan]{len(self.targets)}[/cyan] hosts ({self.targets[0]} - {self.targets[-1]})\n"
                f"Scan Type: [yellow]{scan_type_info}[/yellow] | Ports per host: [green]{len(self.ports)}[/green]\n"
                f"Total Operations: [magenta]{self.total_ports}[/magenta] | Concurrency: [blue]{self.max_concurrency}[/blue]\n"
                f"Service DB: [cyan]{len(self.service_db)}[/cyan] services | Scripts: [magenta]{'Enabled' if self.run_scripts else 'Disabled'}[/magenta]\n"
                f"Show Filtered: [yellow]{'Yes' if self.show_filtered else 'No'}[/yellow]\n"
                f"OS Detection: [green]Optimized (once per IP)[/green]\n"
                f"Started: [white]{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/white]",
                title="CIDR Scan Configuration",
                border_style="blue"
            ))
        else:
            self.console.print(Panel.fit(
                f"[bold]FASTSCAN v2.1 - Advanced Two-Tier Scanner[/bold]\n"
                f"Targets: [cyan]{len(self.targets)}[/cyan] ({', '.join(self.targets[:3])}{'...' if len(self.targets) > 3 else ''})\n"
                f"Scan Type: [yellow]{scan_type_info}[/yellow] | Ports: [green]{len(self.ports)}[/green]\n"
                f"Service DB: [blue]{len(self.service_db)}[/blue] services | Scripts: [magenta]{'Enabled' if self.run_scripts else 'Disabled'}[/magenta]\n"
                f"Show Filtered: [yellow]{'Yes' if self.show_filtered else 'No'}[/yellow]\n"
                f"OS Detection: [green]Optimized (once per IP)[/green]\n"
                f"Architecture: [blue]Tier 1[/blue] (Discovery) → [yellow]Tier 2[/yellow] (Enrichment+Scripts)\n"
                f"Started: [white]{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/white]",
                title="Scan Configuration",
                border_style="blue"
            ))
       
        # Start Tier 2 service detection
        tier2_tasks = []
        for i in range(5):  # 5 concurrent Tier 2 workers
            tier2_tasks.append(asyncio.create_task(self.tier2_service_detection()))
       
        try:
            # Choose layout based on scan type
            if self.is_cidr_scan:
                layout = self.create_cidr_display_layout()
                update_layout_func = self.update_cidr_display_layout
            else:
                layout = self.create_display_layout()
                update_layout_func = self.update_display_layout
           
            # Use Live display with the layout
            with Live(layout, refresh_per_second=4, screen=True) as live:
                # Tier 1: Concurrent port scanning with optimized concurrency for CIDR
                if self.is_cidr_scan:
                    # Reduce concurrency for CIDR scans to prevent overwhelming
                    effective_concurrency = min(self.max_concurrency, 100)
                else:
                    effective_concurrency = self.max_concurrency
                   
                semaphore = asyncio.Semaphore(effective_concurrency)
               
                async def scan_target_port(target: str, port: int):
                    if not self.is_scanning:
                        return
                       
                    async with semaphore:
                        # Check if we should stop before scanning
                        if not self.is_scanning:
                            return
                           
                        # Tier 1: Port discovery
                        result = await self.tier1_port_scan(target, port)
                       
                        # Check if we should stop after scanning
                        if not self.is_scanning:
                            return
                       
                        # Update counters
                        async with self.lock:
                            self.scanned_ports += 1
                            if self.is_cidr_scan:
                                self.target_counters[target]['scanned'] += 1
                       
                        # Update progress bars
                        self.progress.update(
                            self.scan_task,
                            advance=1,
                            open_ports=self.open_ports
                        )
                       
                        # Update CIDR tracker if this is a CIDR scan
                        if self.is_cidr_scan:
                            self.cidr_tracker.update_target_progress(
                                target,
                                self.target_counters[target]['scanned'],
                                len(self.ports),
                                self.target_counters[target]['open']
                            )
                       
                        if result and self.is_scanning:
                            async with self.lock:
                                if result.state == 'open':
                                    self.open_ports += 1
                                    if self.is_cidr_scan:
                                        self.target_counters[target]['open'] += 1
                           
                            # Add to display immediately (only if open or show_filtered is enabled)
                            if result.state == 'open' or (result.state == 'filtered' and self.show_filtered):
                                # Apply cached OS detection if available
                                if target in self.os_cache:
                                    result.os_guess = self.os_cache[target]
                                self.display_results.append(result)
                                self.table_needs_refresh = True
                           
                            # Add to results and send to Tier 2
                            await self.update_results(result)
                            if result.state == 'open':  # Only send open ports to Tier 2 for enrichment
                                await self.tier2_queue.put(result)
                       
                        # Update display periodically (less frequent for performance)
                        refresh_interval = 50 if self.is_cidr_scan else 10
                        if self.table_needs_refresh or self.scanned_ports % refresh_interval == 0:
                            update_layout_func(layout)
                            live.update(layout)
                            self.table_needs_refresh = False
               
                # Create and run all port scanning tasks
                tasks = []
                for target in self.targets:
                    for port in self.ports:
                        if self.is_scanning:
                            task = asyncio.create_task(scan_target_port(target, port))
                            tasks.append(task)
               
                # Wait for all Tier 1 tasks to complete
                await asyncio.gather(*tasks, return_exceptions=True)
               
                # Mark Tier 1 as complete
                if self.is_scanning:
                    self.console.print("\n[yellow][!] Port discovery complete. Finalizing service detection...[/yellow]")
                    logger.info("Port discovery phase completed")
               
                # Wait for Tier 2 to process remaining items with timeout
                start_wait_time = time.time()
                max_wait_time = 30  # Increased timeout for Tier 2
               
                while (not self.tier2_queue.empty() or self.tier2_active > 0) and self.is_scanning:
                    if time.time() - start_wait_time > max_wait_time:
                        remaining = self.tier2_queue.qsize()
                        if remaining > 0:
                            self.console.print(f"[yellow][!] Service detection timeout. {remaining} ports pending.[/yellow]")
                            logger.warning(f"Service detection timeout with {remaining} ports pending")
                        break
                   
                    # Update display
                    update_layout_func(layout)
                    live.update(layout)
                    await asyncio.sleep(0.2)
               
                # Mark scan as complete
                if self.is_scanning:
                    self.scan_complete = True
                    self.console.print("\n[green][✓] Scan completed successfully![/green]")
                    logger.info("Scan completed successfully")
               
                # Final update
                update_layout_func(layout)
                live.update(layout)
               
        except Exception as e:
            self.console.print(f"[red]Error during scan: {e}[/red]")
            logger.error(f"Scan error: {e}", exc_info=True)
            import traceback
            traceback.print_exc()
       
        finally:
            # Stop scanning
            self.is_scanning = False
           
            # Cancel Tier 2 tasks
            for task in tier2_tasks:
                task.cancel()
           
            try:
                await asyncio.wait_for(asyncio.gather(*tier2_tasks, return_exceptions=True), timeout=2.0)
            except asyncio.TimeoutError:
                pass
       
        # Print final results if scan was completed or interrupted
        if self.scanned_ports > 0:
            self.console.print("\n[bold green]=== SCAN COMPLETED ===[/bold green]")
            self.print_final_results()
           
            # Print appropriate summary
            if self.is_cidr_scan:
                self.print_cidr_summary()
            else:
                self.print_summary()
           
            # Save results if requested (non-JSON)
            if self.output_file and not self.json_output:
                self.save_results()
   
    def validate_targets(self):
        """Validate targets before scanning"""
        valid_targets = []
        for target in self.targets:
            try:
                # Quick connectivity test - skip for CIDR to speed up
                if not self.is_cidr_scan:
                    socket.create_connection((target, 80), timeout=1.0)
                valid_targets.append(target)
            except:
                try:
                    # Try with a different approach
                    socket.getaddrinfo(target, None)
                    valid_targets.append(target)
                except socket.gaierror:
                    if not self.is_cidr_scan:  # Don't warn for every IP in CIDR
                        self.console.print(f"[red]Cannot resolve or reach target: {target}[/red]")
                        logger.warning(f"Target validation failed: {target}")
        return valid_targets
   
    def print_final_results(self):
        """Print final results in a comprehensive table"""
        # Filter results based on show_filtered setting
        if self.show_filtered:
            display_results = [r for r in self.results if r.state in ['open', 'filtered']]
        else:
            display_results = [r for r in self.results if r.state == 'open']
       
        if not display_results:
            self.console.print("\n[yellow]No open ports found.[/yellow]")
            return
       
        # Create detailed final table
        table_title = f"FASTSCAN - Final Results | Targets: {len(self.targets)} | Open Ports: {self.open_ports}"
        if self.show_filtered:
            table_title += f" | Filtered Ports: {self.filtered_ports}"
           
        final_table = Table(
            title=table_title,
            show_header=True,
            header_style="bold magenta",
            box=box.ROUNDED,
            title_style="bold green",
            show_lines=True
        )
       
        final_table.add_column("Target", style="cyan", width=15)
        final_table.add_column("Port", style="yellow", width=10)
        final_table.add_column("State", style="bold", width=10)
        final_table.add_column("Service", style="green", width=15)
        final_table.add_column("Version", style="white", width=25)
        final_table.add_column("OS Guess", style="blue", width=20)
        final_table.add_column("Banner", style="dim", width=40)
       
        # Group results by target for cleaner display
        results_by_target = defaultdict(list)
        for result in display_results:
            results_by_target[result.target].append(result)
       
        # Sort targets and their ports
        sorted_targets = sorted(results_by_target.keys())
       
        for target in sorted_targets:
            target_results = sorted(results_by_target[target], key=lambda x: x.port)
            first_row = True
           
            for result in target_results:
                port_str = f"{result.port}/{result.protocol}"
               
                # Set state display
                state_display = result.state
                state_style = "bold green" if state_display == 'open' else "bold blue"
                if state_display == 'filtered':
                    state_style = "bold yellow"
               
                # Clean banner for display
                clean_banner = re.sub(r'\[.*?\]', '', result.banner).strip()
                if not clean_banner:
                    banner_display = "[dim]No banner[/dim]"
                else:
                    banner_display = clean_banner[:37] + "..." if len(clean_banner) > 40 else clean_banner
               
                # Show target only for the first row of each target group
                target_display = target if first_row else ""
               
                final_table.add_row(
                    target_display,
                    port_str,
                    f"[{state_style}]{state_display}[/{state_style}]",
                    result.service,
                    result.version or "[dim]Unknown[/dim]",
                    result.os_guess or "[dim]Unknown[/dim]",
                    banner_display
                )
                first_row = False
       
        self.console.print("\n")
        self.console.print(final_table)
       
        # Print script results if any
        script_results = [r for r in self.results if r.script_results]
        if script_results:
            self.console.print("\n[bold]Script Results:[/bold]")
            for result in script_results:
                if result.script_results:
                    self.console.print(f"\n[cyan]{result.target}:{result.port}[/cyan]")
                    for script, output in result.script_results.items():
                        if output and not (isinstance(output, dict) and not output):
                            self.console.print(f"  [yellow]{script}:[/yellow] {output}")
   
    def print_summary(self):
        """Print comprehensive scan summary"""
        if self.start_time:
            scan_duration = time.time() - self.start_time
            status = "Completed" if self.scan_complete else "Interrupted"
           
            enriched_count = len([r for r in self.results if r.status == 'enriched'])
            script_count = len([r for r in self.results if r.script_results])
            unique_os = len(set(r.os_guess for r in self.results if r.os_guess))
           
            summary_text = f"""
[bold]SCAN SUMMARY[/bold] - [yellow]{status}[/yellow]

Scan duration: [cyan]{scan_duration:.2f}[/cyan] seconds
Targets scanned: [green]{len(self.targets)}[/green]
Total ports scanned: [green]{self.scanned_ports}[/green]
Open ports discovered: [yellow]{self.open_ports}[/yellow]"""
           
            if self.show_filtered:
                summary_text += f"""
Filtered ports: [blue]{self.filtered_ports}[/blue]"""
           
            summary_text += f"""
Services analyzed: [blue]{enriched_count}[/blue]
Scripts executed: [magenta]{script_count}[/magenta]
OS fingerprints: [white]{unique_os}[/white]
Scan rate: [magenta]{self.scanned_ports/scan_duration:.1f}[/magenta] ports/second

Architecture: [blue]Tier 1[/blue] → [yellow]Tier 2[/yellow] concurrent processing
Service DB: [cyan]{len(self.service_db)}[/cyan] services from {', '.join(self.service_db_builder.sources_used)}
OS Detection: [green]Optimized (once per IP)[/green]
"""
           
            self.console.print(Panel.fit(summary_text.strip(),
                border_style="green" if self.scan_complete else "yellow"
            ))
   
    def print_cidr_summary(self):
        """Print CIDR-specific summary"""
        if self.start_time:
            scan_duration = time.time() - self.start_time
            status = "Completed" if self.scan_complete else "Interrupted"
           
            summary = self.cidr_tracker.get_progress_summary()
           
            # Analyze results by target
            targets_with_open_ports = {}
            for result in self.results:
                if result.state == 'open':
                    if result.target not in targets_with_open_ports:
                        targets_with_open_ports[result.target] = 0
                    targets_with_open_ports[result.target] += 1
           
            active_hosts = len(targets_with_open_ports)
            enriched_count = len([r for r in self.results if r.status == 'enriched'])
            script_count = len([r for r in self.results if r.script_results])
           
            summary_text = f"""
[bold]CIDR SCAN SUMMARY[/bold] - [yellow]{status}[/yellow]

Scan duration: [cyan]{scan_duration:.2f}[/cyan] seconds
Targets scanned: [green]{summary['completed_targets']}/{summary['total_targets']}[/green]
Active hosts found: [yellow]{active_hosts}[/yellow]
Total open ports: [red]{summary['total_open_ports']}[/red]"""
           
            if self.show_filtered:
                summary_text += f"""
Filtered ports: [blue]{self.filtered_ports}[/blue]"""
           
            summary_text += f"""
Total ports scanned: [blue]{summary['total_scanned_ports']}[/blue]
Scan rate: [magenta]{summary['scan_rate']:.1f}[/magenta] ports/second

Services analyzed: [blue]{enriched_count}[/blue]
Scripts executed: [magenta]{script_count}[/magenta]
Targets with open ports: [green]{len(targets_with_open_ports)}[/green]
Average ports per active host: [cyan]{(summary['total_open_ports']/active_hosts) if active_hosts > 0 else 0:.1f}[/cyan]
OS Detection: [green]Optimized (once per IP)[/green]
"""
           
            self.console.print(Panel.fit(summary_text.strip(),
                border_style="green" if self.scan_complete else "yellow"
            ))
           
            # Show top targets with most open ports
            if targets_with_open_ports:
                top_targets = sorted(targets_with_open_ports.items(), key=lambda x: x[1], reverse=True)[:5]
                self.console.print("\n[bold]Top targets with open ports:[/bold]")
                for target, count in top_targets:
                    self.console.print(f"  [cyan]{target}:[/cyan] [yellow]{count}[/yellow] open ports")
   
    def save_results(self):
        """Save results to file (non-JSON format)"""
        if not self.output_file or not self.results:
            return
           
        try:
            with open(self.output_file, 'w', encoding='utf-8') as f:
                f.write(f"FastScan Report - Advanced Two-Tier Scan\n")
                f.write(f"Targets: {', '.join(self.targets)}\n")
                f.write(f"Scan time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Protocol: {'UDP' if self.udp else 'TCP'}\n")
                f.write(f"Scan type: {self.scan_type}\n")
                f.write(f"Show filtered: {'Yes' if self.show_filtered else 'No'}\n")
                f.write(f"OS Detection: Optimized (once per IP)\n")
                f.write("="*150 + "\n")
                f.write(f"{'TARGET':<15} {'PORT':<10} {'STATE':<12} {'SERVICE':<15} {'VERSION':<25} {'OS':<20} {'BANNER':<50}\n")
                f.write("="*150 + "\n")
               
                # Filter results based on show_filtered setting
                if self.show_filtered:
                    save_results = [r for r in self.results if r.state in ['open', 'filtered']]
                else:
                    save_results = [r for r in self.results if r.state == 'open']
               
                # Group by target for cleaner output
                results_by_target = defaultdict(list)
                for result in save_results:
                    results_by_target[result.target].append(result)
               
                sorted_targets = sorted(results_by_target.keys())
                for target in sorted_targets:
                    target_results = sorted(results_by_target[target], key=lambda x: x.port)
                    first_row = True
                   
                    for result in target_results:
                        port_str = f"{result.port}/{result.protocol}"
                        banner = re.sub(r'\[.*?\]', '', result.banner).strip()
                       
                        # Show target only for first row of each target
                        target_display = target if first_row else ""
                       
                        f.write(f"{target_display:<15} {port_str:<10} {result.state:<12} {result.service:<15} "
                               f"{result.version:<25} {result.os_guess:<20} {banner}\n")
                        first_row = False
               
                f.write("\n" + "="*150 + "\n")
                f.write(f"Total open ports: {self.open_ports}\n")
                if self.show_filtered:
                    f.write(f"Total filtered ports: {self.filtered_ports}\n")
                f.write(f"Scan duration: {time.time() - self.start_time:.2f} seconds\n")
           
            self.console.print(f"[green][✓] Results saved to: {self.output_file}[/green]")
            logger.info(f"Results saved to {self.output_file}")
           
        except Exception as e:
            self.console.print(f"[red][!] Error saving results: {e}[/red]")
            logger.error(f"Failed to save results: {e}")
   
    def stop_scan(self):
        """Stop the scan gracefully with partial save"""
        self.is_scanning = False
        self.console.print("\n[yellow][!] Scan interruption requested. Stopping gracefully...[/yellow]")
        logger.info("Scan interruption requested")
       
        # Save partial results if output file specified
        if self.output_file and self.results:
            self.console.print("[yellow][!] Saving partial results...[/yellow]")
            if self.json_output:
                # JSON is already incrementally written
                pass
            else:
                self.save_results()

    # ==================== DISPLAY LAYOUTS ====================
   
    def create_display_layout(self) -> Layout:
        """Create the main display layout"""
        layout = Layout()
       
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="main")
        )
       
        layout["main"].split_row(
            Layout(name="progress", size=30),
            Layout(name="results")
        )
       
        return layout
   
    def create_cidr_display_layout(self) -> Layout:
        """Create specialized layout for CIDR range scanning"""
        layout = Layout()
       
        # Split into header, main content, and footer
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="main"),
            Layout(name="footer", size=6)
        )
       
        # Split main area into progress and results
        layout["main"].split_row(
            Layout(name="progress", size=50),
            Layout(name="results")
        )
       
        return layout
   
    def update_display_layout(self, layout: Layout) -> Layout:
        """Update the layout with current data"""
        # Header
        scan_type_display = f"{self.scan_type.upper()} scan"
        if self.scan_type == "syn" and not SCAPY_AVAILABLE:
            scan_type_display += " (connect fallback)"
           
        header_content = f"[bold blue]FASTSCAN v2.1[/bold blue] | Targets: {len(self.targets)} | {scan_type_display} | Ports: {len(self.ports)} | Open: {self.open_ports}"
        if self.show_filtered:
            header_content += f" | Filtered: {self.filtered_ports}"
        header_content += f" | OS Detection: [green]Optimized[/green]"
        layout["header"].update(
            Panel(header_content, style="bold green")
        )
       
        # Progress
        progress_content = self.progress
        layout["progress"].update(
            Panel(progress_content, title="Progress", border_style="blue")
        )
       
        # Results table
        results_table = self.create_results_table()
        layout["results"].update(
            Panel(results_table, title="Open Ports", border_style="yellow")
        )
       
        return layout
   
    def update_cidr_display_layout(self, layout: Layout) -> Layout:
        """Update CIDR layout with current data"""
        # Header with enhanced CIDR info
        scan_type_display = f"{self.scan_type.upper()} scan"
        if self.scan_type == "syn" and not SCAPY_AVAILABLE:
            scan_type_display += " (connect fallback)"
           
        summary = self.cidr_tracker.get_progress_summary()
       
        header_content = f"""
[bold blue]FASTSCAN v2.1 - CIDR Range Scan[/bold blue] |
Targets: [cyan]{summary['completed_targets']}/{summary['total_targets']}[/cyan] |
Open Ports: [green]{summary['total_open_ports']}[/green] |
Rate: [yellow]{summary['scan_rate']:.1f}[/yellow] ports/s |
OS Detection: [green]Optimized[/green]
""".strip()
       
        if self.show_filtered:
            header_content += f" | Filtered: {self.filtered_ports}"
           
        layout["header"].update(
            Panel(header_content, style="bold green")
        )
       
        # Progress panel
        progress_content = self.progress
        layout["progress"].update(
            Panel(progress_content, title="Scan Progress", border_style="blue")
        )
       
        # Results table
        results_table = self.create_results_table()
        layout["results"].update(
            Panel(results_table, title="Open Ports Discovered", border_style="yellow")
        )
       
        # Footer with current activity
        footer_content = self.create_footer_content()
        layout["footer"].update(
            Panel(footer_content, title="Current Activity", border_style="green")
        )
       
        return layout
   
    def create_footer_content(self) -> str:
        """Create footer content showing current activity"""
        # Find currently active targets
        active_targets = []
        for target in self.targets:
            counter = self.target_counters[target]
            if 0 < counter['scanned'] < len(self.ports):
                active_targets.append(target)
       
        if active_targets:
            current_targets = ", ".join(active_targets[:3])
            if len(active_targets) > 3:
                current_targets += f" and {len(active_targets) - 3} more"
           
            # Get some recent results
            recent_results = self.display_results[-5:] if self.display_results else []
            recent_info = ""
            if recent_results:
                recent_open = [f"{r.target}:{r.port}" for r in recent_results[-3:] if r.state == 'open']
                if recent_open:
                    recent_info = f" | Recent: {', '.join(recent_open)}"
           
            return f"Active: {current_targets}{recent_info}"
        else:
            return "Initializing scan..."
   
    def create_results_table(self) -> Table:
        """Create results table with current data - ensures sorted output"""
        table = Table(
            show_header=True,
            header_style="bold magenta",
            box=box.ROUNDED,
            show_lines=False
        )
       
        table.add_column("Target", style="cyan", width=15)
        table.add_column("Port", style="yellow", width=8)
        table.add_column("State", style="bold", width=10)
        table.add_column("Service", style="green", width=15)
        table.add_column("Version", style="white", width=20)
        table.add_column("OS", style="blue", width=15)
       
        # Filter results based on show_filtered setting
        if self.show_filtered:
            display_results = [r for r in self.display_results if r.state in ['open', 'filtered']]
        else:
            display_results = [r for r in self.display_results if r.state == 'open']
       
        # Group results by target for cleaner display
        results_by_target = defaultdict(list)
        for result in display_results:
            results_by_target[result.target].append(result)
       
        # Sort by target, then by port number in ascending order
        sorted_targets = sorted(results_by_target.keys())
       
        for target in sorted_targets:
            target_results = sorted(results_by_target[target], key=lambda x: x.port)
            first_row = True
           
            for result in target_results:
                port_str = f"{result.port}/{result.protocol}"
               
                # Set state display
                state_display = result.state
                state_style = "bold green" if state_display == 'open' else "bold blue"
                if state_display == 'filtered':
                    state_style = "bold yellow"
                   
                service_style = "bold cyan" if result.status == 'enriched' else "cyan"
               
                # Truncate long version strings
                version_display = result.version
                if version_display and len(version_display) > 25:
                    version_display = version_display[:22] + "..."
               
                # Show target only for the first row of each target group
                target_display = target if first_row else ""
               
                table.add_row(
                    target_display,
                    port_str,
                    f"[{state_style}]{state_display}[/{state_style}]",
                    f"[{service_style}]{result.service}[/{service_style}]",
                    version_display or "[dim]Unknown[/dim]",
                    result.os_guess or "[dim]Unknown[/dim]"
                )
                first_row = False
       
        return table

def parse_ports(ports_str: str) -> List[int]:
    """Parse port string into list of ports"""
    ports = set()
   
    if not ports_str:
        # Default to common ports instead of all ports for better performance
        common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
            993, 995, 1723, 3306, 3389, 5900, 8080, 8443
        ]
        return common_ports
   
    if ports_str.lower() == "all":
        # IMPORTANT FIX: Include well-known ports (0-1023) in "all" scan
        # This ensures that when scanning "all" ports, well-known ports are included
        return list(range(1, 65536))
   
    if ports_str.lower() == "well-known":
        # Well-known ports (0-1023)
        return list(range(1, 1024))
   
    # Handle filtered ports internally when -f is used
    if ports_str.lower() == "filtered":
        # Common filtered ports to check
        filtered_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
            993, 995, 1723, 3306, 3389, 5900, 8080, 8443,
            # Additional common filtered ports
            135, 139, 445, 1433, 1434, 1723, 1900, 3306, 3389, 5432,
            5900, 6000, 8000, 8008, 8080, 8443, 8888, 9000, 9090, 10000
        ]
        return filtered_ports
   
    parts = ports_str.split(',')
   
    for part in parts:
        part = part.strip()
        if '-' in part:
            start, end = part.split('-')
            try:
                start_port = int(start)
                end_port = int(end)
                ports.update(range(start_port, end_port + 1))
            except ValueError:
                print(f"[!] Invalid port range: {part}")
                continue
        else:
            try:
                ports.add(int(part))
            except ValueError:
                print(f"[!] Invalid port: {part}")
                continue
   
    return sorted(ports)

def display_help():
    """Display comprehensive help information"""
    help_text = """
[bold blue]FASTSCAN - Advanced Port Scanner v2.1[/bold blue]

[bold]USAGE:[/bold]
  python3 fastscan.py [OPTIONS] -t TARGET
  python3 fastscan.py [OPTIONS] -c CIDR_RANGE

[bold]BASIC OPTIONS:[/bold]
  -t, --target TARGET        Target host (IP address or domain name)
  -c, --cidr CIDR_RANGE      CIDR network range (e.g., 192.168.1.0/24)
  -p, --ports PORTS          Ports to scan (default: common ports)
                             Examples: 'all', '22,80,443', '1-1000'

[bold]SCAN TYPE OPTIONS:[/bold]
  --syn                      Use SYN scan (requires root privileges)
  --udp                      Scan UDP ports instead of TCP
  -f, --show-filtered        Show filtered ports in results

[bold]OUTPUT OPTIONS:[/bold]
  -o, --output FILE          Save results to file
  --json                     Output in JSON format

[bold]ADVANCED OPTIONS:[/bold]
  --rate-limit RATE          Rate limit in packets per second (0 = unlimited)
  --timeout SECONDS          Connection timeout in seconds (default: 2.0)
  --max-concurrency NUM      Maximum concurrent connections (default: 500)
  --scripts                  Run NSE-like scripts for service detection
  --refresh-db               Refresh service database
  --log-level LEVEL          Set log level (DEBUG, INFO, WARNING, ERROR)

[bold]EXAMPLES:[/bold]
  1. Scan common ports on a single host:
     python3 fastscan.py -t 192.168.1.1

  2. Scan specific ports on a domain:
     python3 fastscan.py -t example.com -p 80,443,22

  3. Scan entire network range:
     python3 fastscan.py -c 192.168.1.0/24

  4. Full scan with service detection:
     python3 fastscan.py -t target.com -p all --scripts

  5. UDP scan with rate limiting:
     python3 fastscan.py -t 192.168.1.1 --udp -p 53,161 --rate-limit 100

  6. Show filtered ports:
     python3 fastscan.py -t example.com -f

  7. Save results to JSON:
     python3 fastscan.py -t example.com -o results.json --json

[bold]NOTES:[/bold]
  • SYN scan requires root privileges and Scapy library
  • Service detection works best with --scripts option
  • Use --refresh-db if service detection seems outdated
  • Rate limiting helps avoid detection and network congestion
  • CIDR range scans show enhanced progress tracking
  • Use -f to see filtered ports (useful for firewall testing)
  • OS detection is optimized to run only once per IP address
  • "all" ports scan includes well-known ports (0-1023) and full range (1-65535)
  • Output displays target IP only once per group of ports for cleaner view
  • Default ports: 21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443
"""
   
    console = Console()
    console.print(Panel(help_text, title="FASTSCAN HELP", border_style="green"))

async def main_async():
    # Check if help is requested
    if len(sys.argv) == 1 or '-h' in sys.argv or '--help' in sys.argv:
        display_help()
        return
   
    parser = argparse.ArgumentParser(
        description="FASTSCAN - Advanced Real-time Two-Tier Port Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=False
    )
   
    parser.add_argument("-t", "--target", help="Target host (IP or domain)")
    parser.add_argument("-c", "--cidr", help="CIDR network (e.g., 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default="",
                       help="Ports to scan: 'all' for 1-65535, range (1-1000), list (22,80,443), or default common ports")
   
    # Scan type options
    scan_group = parser.add_mutually_exclusive_group()
    scan_group.add_argument("--syn", action="store_true",
                          help="Use SYN scan (requires root and Scapy)")
    scan_group.add_argument("--udp", action="store_true",
                          help="Scan UDP ports instead of TCP")
   
    # Output options
    parser.add_argument("-o", "--output", help="Save output to file")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
   
    # Filtered ports option
    parser.add_argument("-f", "--show-filtered", action="store_true",
                       help="Show filtered ports in results")
   
    # Advanced options
    parser.add_argument("--rate-limit", type=int, default=0,
                       help="Rate limit in packets per second (0 = unlimited)")
    parser.add_argument("--timeout", type=float, default=2.0,
                       help="Connection timeout in seconds")
    parser.add_argument("--max-concurrency", type=int, default=500,
                       help="Maximum concurrent connections")
    parser.add_argument("--log-level", default="WARNING",
                       choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                       help="Set logging level")
   
    # Feature flags
    parser.add_argument("--scripts", action="store_true",
                       help="Run NSE-like scripts for service detection")
    parser.add_argument("--refresh-db", action="store_true",
                       help="Refresh service database")
   
    # Help option
    parser.add_argument("-h", "--help", action="store_true",
                       help="Show this help message and exit")
   
    args = parser.parse_args()
   
    if args.help:
        display_help()
        return
   
    if not args.target and not args.cidr:
        print("[!] Either --target or --cidr must be specified")
        print("\nUse 'python3 fastscan.py --help' for usage information.")
        sys.exit(1)
   
    ports = parse_ports(args.ports)
   
    if not ports:
        print("[!] No valid ports specified")
        sys.exit(1)
   
    # Determine scan type
    scan_type = "connect"
    if args.syn:
        scan_type = "syn"
    elif args.udp:
        scan_type = "udp"
   
    target = args.target if args.target else "cidr_scan"
    cidr = args.cidr
   
    scanner = PortScanner(
        target=target,
        ports=ports,
        scan_type=scan_type,
        udp=args.udp,
        output_file=args.output,
        json_output=args.json,
        rate_limit=args.rate_limit,
        cidr=cidr,
        timeout=args.timeout,
        max_concurrency=args.max_concurrency,
        run_scripts=args.scripts,
        refresh_db=args.refresh_db,
        show_filtered=args.show_filtered,
        log_level=args.log_level
    )
   
    try:
        await scanner.run_scan()
    except KeyboardInterrupt:
        print(f"\n[!] Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error during scan: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

def main():
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        print(f"\n[!] Program terminated by user")
        sys.exit(1)

# =============================================================================
# VULNERABILITY SCANNING & REPORTING MODULE
# Appended after original FASTSCAN code - NO CHANGES TO ORIGINAL CODE
# =============================================================================

import subprocess
import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional
import tempfile

class VulnerabilityScanner:
    """Enhanced vulnerability scanner with SearchSploit integration"""
    
    def __init__(self, console):
        self.console = console
        self.results = []
        self.exploit_db_path = "/usr/share/exploitdb"  # Default Exploit-DB path
        
    def check_searchsploit_available(self) -> bool:
        """Check if searchsploit is available in the system"""
        try:
            result = subprocess.run(["which", "searchsploit"], 
                                  capture_output=True, text=True)
            return result.returncode == 0
        except Exception:
            return False
    
    def search_service_exploits(self, service_name: str, version: str = "") -> List[Dict[str, str]]:
        """Search for exploits for a specific service"""
        exploits = []
        
        if not service_name or service_name.lower() in ["unknown", "tcp", "udp"]:
            return exploits
        
        try:
            # Build search query
            search_terms = [service_name]
            if version:
                # Extract version numbers for more precise searching
                version_numbers = re.findall(r'\d+\.\d+(?:\.\d+)?', version)
                if version_numbers:
                    search_terms.extend(version_numbers)
            
            # Search using searchsploit
            query = " ".join(search_terms)
            cmd = ["searchsploit", "--json", query]
            
            self.console.print(f"[dim]Searching exploits for: {service_name} {version}[/dim]")
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout:
                try:
                    exploit_data = json.loads(result.stdout)
                    
                    if "RESULTS_EXPLOIT" in exploit_data:
                        for exploit in exploit_data["RESULTS_EXPLOIT"][:10]:  # Limit to top 10
                            exploits.append({
                                "title": exploit.get("Title", ""),
                                "edb_id": exploit.get("EDB-ID", ""),
                                "type": exploit.get("Type", ""),
                                "platform": exploit.get("Platform", ""),
                                "path": exploit.get("Path", ""),
                                "date": exploit.get("Date", "")
                            })
                    
                    # Also check RESULTS_SHELLCODE
                    if "RESULTS_SHELLCODE" in exploit_data:
                        for exploit in exploit_data["RESULTS_SHELLCODE"][:5]:
                            exploits.append({
                                "title": exploit.get("Title", ""),
                                "edb_id": exploit.get("EDB-ID", ""),
                                "type": "Shellcode",
                                "platform": exploit.get("Platform", ""),
                                "path": exploit.get("Path", ""),
                                "date": exploit.get("Date", "")
                            })
                            
                except json.JSONDecodeError:
                    self.console.print(f"[yellow]Failed to parse searchsploit JSON output[/yellow]")
        
        except subprocess.TimeoutExpired:
            self.console.print(f"[yellow]Searchsploit timeout for {service_name}[/yellow]")
        except Exception as e:
            self.console.print(f"[yellow]Error searching exploits for {service_name}: {e}[/yellow]")
        
        return exploits
    
    def analyze_services_for_vulnerabilities(self, scan_results: List[Any]) -> List[Dict[str, Any]]:
        """Analyze all discovered services for vulnerabilities"""
        vuln_results = []
        
        if not self.check_searchsploit_available():
            self.console.print("[red]❌ searchsploit not found in system. Please install exploitdb package.[/red]")
            return vuln_results
        
        self.console.print("\n[bold blue]🔍 Starting Vulnerability Analysis...[/bold blue]")
        
        # Group by target and service
        target_services = {}
        for result in scan_results:
            if hasattr(result, 'state') and result.state == 'open':
                target = getattr(result, 'target', 'unknown')
                service = getattr(result, 'service', 'unknown')
                version = getattr(result, 'version', '')
                port = getattr(result, 'port', 0)
                protocol = getattr(result, 'protocol', 'tcp')
                
                if service.lower() not in ['unknown', 'tcp', 'udp']:
                    key = f"{target}:{port}/{protocol}"
                    if key not in target_services:
                        target_services[key] = {
                            'target': target,
                            'port': port,
                            'protocol': protocol,
                            'service': service,
                            'version': version,
                            'exploits': []
                        }
        
        # Search for exploits for each unique service
        total_services = len(target_services)
        current_service = 0
        
        for key, service_info in target_services.items():
            current_service += 1
            self.console.print(f"[cyan]Scanning service {current_service}/{total_services}: {service_info['service']} {service_info['version']}[/cyan]")
            
            exploits = self.search_service_exploits(service_info['service'], service_info['version'])
            service_info['exploits'] = exploits
            
            if exploits:
                vuln_results.append(service_info)
        
        return vuln_results
    
    def display_vulnerability_table(self, vuln_results: List[Dict[str, Any]]):
        """Display vulnerabilities in a formatted table"""
        from rich.table import Table
        from rich import box
        
        if not vuln_results:
            self.console.print("\n[green]✅ No known vulnerabilities found for the discovered services.[/green]")
            return
        
        table = Table(
            title="🎯 Discovered Vulnerabilities",
            show_header=True,
            header_style="bold red",
            box=box.ROUNDED,
            show_lines=True
        )
        
        table.add_column("Target", style="cyan", width=18)
        table.add_column("Service", style="yellow", width=20)
        table.add_column("Exploit DB ID", style="green", width=12)
        table.add_column("Title", style="white", width=50)
        table.add_column("Type", style="magenta", width=12)
        table.add_column("Platform", style="blue", width=15)
        
        for result in vuln_results:
            target_display = f"{result['target']}:{result['port']}"
            service_display = f"{result['service']} {result['version']}".strip()
            
            for exploit in result['exploits'][:3]:  # Show max 3 exploits per service
                edb_id = exploit.get('edb_id', 'N/A')
                title = exploit.get('title', '')[:47] + "..." if len(exploit.get('title', '')) > 50 else exploit.get('title', '')
                exploit_type = exploit.get('type', 'Unknown')
                platform = exploit.get('platform', 'Multiple')
                
                table.add_row(
                    target_display,
                    service_display,
                    f"EDB-{edb_id}" if edb_id != 'N/A' else edb_id,
                    title,
                    exploit_type,
                    platform
                )
                
                # Reset service display for subsequent exploits for same service
                service_display = ""
                target_display = ""
        
        self.console.print("\n")
        self.console.print(table)
        
        # Show summary
        total_exploits = sum(len(result['exploits']) for result in vuln_results)
        self.console.print(f"\n[bold red]📊 Total: {total_exploits} exploits found across {len(vuln_results)} services[/bold red]")

class ReportGenerator:
    """Enhanced report generator with multiple formats"""
    
    def __init__(self, console):
        self.console = console
    
    def generate_filename(self, target: str, format_type: str) -> str:
        """Generate standardized filename"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        # Extract IP from target if it's in IP:port format
        base_target = target.split(':')[0] if ':' in target else target
        return f"report{timestamp}ip{base_target}.{format_type}"
    
    def generate_txt_report(self, scan_results: List[Any], vuln_results: List[Dict[str, Any]], filename: str):
        """Generate TXT report"""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("=" * 80 + "\n")
                f.write("FASTSCAN SECURITY ASSESSMENT REPORT\n")
                f.write("=" * 80 + "\n\n")
                
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                
                # Scan Results
                f.write("\n" + "=" * 50 + "\n")
                f.write("SCAN RESULTS\n")
                f.write("=" * 50 + "\n")
                
                # Group by target
                targets = {}
                for result in scan_results:
                    if hasattr(result, 'target'):
                        target = result.target
                        if target not in targets:
                            targets[target] = []
                        targets[target].append(result)
                
                for target, results in targets.items():
                    f.write(f"\nTarget: {target}\n")
                    f.write("-" * 40 + "\n")
                    for result in results:
                        if hasattr(result, 'state') and result.state == 'open':
                            port = getattr(result, 'port', 'N/A')
                            service = getattr(result, 'service', 'unknown')
                            version = getattr(result, 'version', '')
                            protocol = getattr(result, 'protocol', 'tcp')
                            f.write(f"  {port}/{protocol} - {service} {version}\n")
                
                # Vulnerability Results
                if vuln_results:
                    f.write("\n" + "=" * 50 + "\n")
                    f.write("VULNERABILITY ASSESSMENT\n")
                    f.write("=" * 50 + "\n")
                    
                    for vuln in vuln_results:
                        f.write(f"\nService: {vuln['service']} {vuln['version']} on {vuln['target']}:{vuln['port']}\n")
                        for exploit in vuln['exploits']:
                            f.write(f"  EDB-{exploit.get('edb_id', 'N/A')}: {exploit.get('title', '')}\n")
                            f.write(f"    Type: {exploit.get('type', 'Unknown')} | Platform: {exploit.get('platform', 'Multiple')}\n")
                
                f.write("\n" + "=" * 80 + "\n")
                f.write("END OF REPORT\n")
                f.write("=" * 80 + "\n")
            
            self.console.print(f"[green]✅ TXT report saved: {filename}[/green]")
            
        except Exception as e:
            self.console.print(f"[red]❌ Error generating TXT report: {e}[/red]")
    
    def generate_json_report(self, scan_results: List[Any], vuln_results: List[Dict[str, Any]], filename: str):
        """Generate JSON report"""
        try:
            report_data = {
                "metadata": {
                    "tool": "FASTSCAN with Vulnerability Assessment",
                    "generated": datetime.now().isoformat(),
                    "version": "2.1"
                },
                "scan_results": [],
                "vulnerabilities": vuln_results
            }
            
            # Convert scan results to serializable format
            for result in scan_results:
                if hasattr(result, 'to_dict'):
                    report_data["scan_results"].append(result.to_dict())
                else:
                    # Fallback for basic result objects
                    result_dict = {}
                    for attr in ['target', 'port', 'protocol', 'state', 'service', 'version', 'banner']:
                        if hasattr(result, attr):
                            result_dict[attr] = getattr(result, attr)
                    report_data["scan_results"].append(result_dict)
            
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2, ensure_ascii=False)
            
            self.console.print(f"[green]✅ JSON report saved: {filename}[/green]")
            
        except Exception as e:
            self.console.print(f"[red]❌ Error generating JSON report: {e}[/red]")
    
    def generate_pdf_report(self, scan_results: List[Any], vuln_results: List[Dict[str, Any]], filename: str):
        """Generate PDF report using text-based approach"""
        try:
            # Create a simple PDF using reportlab if available, otherwise create text file with .pdf extension
            try:
                from reportlab.lib.pagesizes import letter
                from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
                from reportlab.lib.styles import getSampleStyleSheet
                from reportlab.lib import colors
                from reportlab.lib.units import inch
                
                doc = SimpleDocTemplate(filename, pagesize=letter)
                styles = getSampleStyleSheet()
                story = []
                
                # Title
                title = Paragraph("FASTSCAN SECURITY ASSESSMENT REPORT", styles['Title'])
                story.append(title)
                story.append(Spacer(1, 0.2*inch))
                
                # Metadata
                metadata = Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal'])
                story.append(metadata)
                story.append(Spacer(1, 0.3*inch))
                
                # Scan Results
                scan_title = Paragraph("SCAN RESULTS", styles['Heading2'])
                story.append(scan_title)
                story.append(Spacer(1, 0.1*inch))
                
                # Create scan results table
                scan_data = [['Target', 'Port', 'Service', 'Version', 'State']]
                for result in scan_results:
                    if hasattr(result, 'state') and result.state == 'open':
                        target = getattr(result, 'target', 'N/A')
                        port = getattr(result, 'port', 'N/A')
                        service = getattr(result, 'service', 'unknown')
                        version = getattr(result, 'version', '')
                        state = getattr(result, 'state', 'unknown')
                        scan_data.append([target, str(port), service, version, state])
                
                if len(scan_data) > 1:
                    scan_table = Table(scan_data, colWidths=[1.5*inch, 0.7*inch, 1.2*inch, 1.5*inch, 0.8*inch])
                    scan_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 10),
                        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                        ('FONTSIZE', (0, 1), (-1, -1), 8),
                        ('GRID', (0, 0), (-1, -1), 1, colors.black)
                    ]))
                    story.append(scan_table)
                else:
                    story.append(Paragraph("No open ports found", styles['Normal']))
                
                story.append(Spacer(1, 0.3*inch))
                
                # Vulnerability Results
                if vuln_results:
                    vuln_title = Paragraph("VULNERABILITY ASSESSMENT", styles['Heading2'])
                    story.append(vuln_title)
                    story.append(Spacer(1, 0.1*inch))
                    
                    for vuln in vuln_results:
                        service_text = f"Service: {vuln['service']} {vuln['version']} on {vuln['target']}:{vuln['port']}"
                        story.append(Paragraph(service_text, styles['Heading3']))
                        
                        for exploit in vuln['exploits']:
                            exploit_text = f"EDB-{exploit.get('edb_id', 'N/A')}: {exploit.get('title', '')}"
                            story.append(Paragraph(exploit_text, styles['Normal']))
                            
                            details_text = f"Type: {exploit.get('type', 'Unknown')} | Platform: {exploit.get('platform', 'Multiple')}"
                            story.append(Paragraph(details_text, styles['Italic']))
                            story.append(Spacer(1, 0.05*inch))
                        
                        story.append(Spacer(1, 0.1*inch))
                
                doc.build(story)
                self.console.print(f"[green]✅ PDF report saved: {filename}[/green]")
                
            except ImportError:
                # Fallback: create a text file with PDF extension
                self.console.print("[yellow]⚠️  reportlab not available, creating simple text-based PDF[/yellow]")
                txt_filename = filename.replace('.pdf', '.txt')
                self.generate_txt_report(scan_results, vuln_results, txt_filename)
                os.rename(txt_filename, filename)
                self.console.print(f"[green]✅ PDF (text) report saved: {filename}[/green]")
                
        except Exception as e:
            self.console.print(f"[red]❌ Error generating PDF report: {e}[/red]")

def interactive_vulnerability_workflow(original_scanner) -> List[Dict[str, Any]]:
    """Interactive vulnerability scanning workflow"""
    console = Console()
    vuln_results = []
    
    # Ask for vulnerability scanning
    console.print("\n[bold yellow]" + "="*60 + "[/bold yellow]")
    console.print("[bold yellow]                  VULNERABILITY ASSESSMENT                 [/bold yellow]")
    console.print("[bold yellow]" + "="*60 + "[/bold yellow]")
    
    response = input("\nDo you want to scan for vulnerabilities? (y/n): ").strip().lower()
    
    if response in ['y', 'yes']:
        scanner = VulnerabilityScanner(console)
        # Use the scan results from the original scanner
        scan_results = original_scanner.results if hasattr(original_scanner, 'results') else []
        vuln_results = scanner.analyze_services_for_vulnerabilities(scan_results)
        scanner.display_vulnerability_table(vuln_results)
    
    return vuln_results

def interactive_report_workflow(original_scanner, vuln_results: List[Dict[str, Any]]):
    """Interactive report generation workflow"""
    console = Console()
    
    # Ask for report generation
    console.print("\n[bold green]" + "="*60 + "[/bold green]")
    console.print("[bold green]                     REPORT GENERATION                    [/bold green]")
    console.print("[bold green]" + "="*60 + "[/bold green]")
    
    response = input("\nDo you want to generate a report? (y/n): ").strip().lower()
    
    if response in ['y', 'yes']:
        console.print("\n[bold]Available report formats:[/bold]")
        console.print("  a = TXT report")
        console.print("  b = JSON report") 
        console.print("  c = PDF report")
        console.print("\nEnter formats separated by commas (e.g., 'a,b,c' for all):")
        
        format_choice = input("Formats: ").strip().lower()
        
        formats = []
        if 'a' in format_choice:
            formats.append('txt')
        if 'b' in format_choice:
            formats.append('json')
        if 'c' in format_choice:
            formats.append('pdf')
        
        if not formats:
            console.print("[yellow]⚠️  No valid formats selected. Skipping report generation.[/yellow]")
            return
        
        # Get primary target for filename
        primary_target = "unknown"
        scan_results = original_scanner.results if hasattr(original_scanner, 'results') else []
        for result in scan_results:
            if hasattr(result, 'target'):
                primary_target = result.target
                break
        
        generator = ReportGenerator(console)
        
        for fmt in formats:
            filename = generator.generate_filename(primary_target, fmt)
            if fmt == 'txt':
                generator.generate_txt_report(scan_results, vuln_results, filename)
            elif fmt == 'json':
                generator.generate_json_report(scan_results, vuln_results, filename)
            elif fmt == 'pdf':
                generator.generate_pdf_report(scan_results, vuln_results, filename)

# =============================================================================
# ENHANCED MAIN WRAPPER 
# This wraps the original main() to add vulnerability features
# =============================================================================

def enhanced_main():
    """Enhanced main function that wraps the original scanner with vulnerability features"""
    from rich.console import Console
    
    console = Console()
    
    try:
        # Run the original scan
        console.print("[bold blue]🚀 Starting FASTSCAN Port Scanner...[/bold blue]")
        
        # We need to capture the scanner instance to get results
        # For now, we'll run the original main and then prompt for additional features
        import asyncio
        
        # Create a custom scanner instance to capture results
        if len(sys.argv) == 1 or '-h' in sys.argv or '--help' in sys.argv:
            display_help()
            return
        
        parser = argparse.ArgumentParser(add_help=False)
        parser.add_argument("-t", "--target")
        parser.add_argument("-c", "--cidr")
        parser.add_argument("-p", "--ports", default="")
        parser.add_argument("--syn", action="store_true")
        parser.add_argument("--udp", action="store_true")
        parser.add_argument("-o", "--output")
        parser.add_argument("--json", action="store_true")
        parser.add_argument("-f", "--show-filtered", action="store_true")
        parser.add_argument("--rate-limit", type=int, default=0)
        parser.add_argument("--timeout", type=float, default=2.0)
        parser.add_argument("--max-concurrency", type=int, default=500)
        parser.add_argument("--log-level", default="WARNING")
        parser.add_argument("--scripts", action="store_true")
        parser.add_argument("--refresh-db", action="store_true")
        parser.add_argument("-h", "--help", action="store_true")
        
        args = parser.parse_args()
        
        if args.help:
            display_help()
            return
        
        if not args.target and not args.cidr:
            print("[!] Either --target or --cidr must be specified")
            sys.exit(1)
        
        ports = parse_ports(args.ports)
        
        if not ports:
            print("[!] No valid ports specified")
            sys.exit(1)
        
        # Determine scan type
        scan_type = "connect"
        if args.syn:
            scan_type = "syn"
        elif args.udp:
            scan_type = "udp"
        
        target = args.target if args.target else "cidr_scan"
        cidr = args.cidr
        
        # Create and run scanner
        scanner = PortScanner(
            target=target,
            ports=ports,
            scan_type=scan_type,
            udp=args.udp,
            output_file=args.output,
            json_output=args.json,
            rate_limit=args.rate_limit,
            cidr=cidr,
            timeout=args.timeout,
            max_concurrency=args.max_concurrency,
            run_scripts=args.scripts,
            refresh_db=args.refresh_db,
            show_filtered=args.show_filtered,
            log_level=args.log_level
        )
        
        # Run the scan
        asyncio.run(scanner.run_scan())
        
        console.print("\n[bold green]✅ Port scan completed![/bold green]")
        
        # Interactive vulnerability scanning
        vuln_results = interactive_vulnerability_workflow(scanner)
        
        # Interactive report generation  
        interactive_report_workflow(scanner, vuln_results)
        
        console.print("\n[bold green]🎉 FASTSCAN with Vulnerability Assessment completed![/bold green]")
        
    except KeyboardInterrupt:
        console.print("\n[red]❌ Scan interrupted by user[/red]")
    except Exception as e:
        console.print(f"\n[red]❌ Error during enhanced scan: {e}[/red]")
        import traceback
        traceback.print_exc()

# =============================================================================
# MAIN EXECUTION BLOCK
# =============================================================================

if __name__ == "__main__":
    # Use enhanced_main() for vulnerability features
    # or main() for original functionality
    enhanced_main()
