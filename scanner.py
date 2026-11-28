"""TCP connect scanner with banner grabbing and service identification (socket only)."""
import socket
from concurrent.futures import ThreadPoolExecutor

from .models import PortResult

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2375: "docker", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http", 8080: "http",
    8081: "http", 8443: "https", 9200: "elasticsearch", 27017: "mongodb",
}
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888}
TLS_PORTS = {443, 465, 636, 993, 995, 8443}


def parse_ports(spec: str):
    """'common' | '1-1024' | '22,80,443' | '1-100,443' -> sorted list of ints."""
    spec = spec.strip().lower()
    if spec == "common":
        return sorted(COMMON_PORTS)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad or not ports:
        raise ValueError("Ports must be between 1 and 65535.")
    return sorted(ports)


def identify_service(port: int, banner: str) -> str:
    b = banner.lower()
    if b.startswith("ssh-"):
        return "ssh"
    if b.startswith("http/"):
        return "https" if port in TLS_PORTS else "http"
    if b.startswith("220") and "ftp" in b:
        return "ftp"
    if b.startswith("220") and "smtp" in b:
        return "smtp"
    if b.startswith("+ok"):
        return "pop3"
    if b.startswith("* ok"):
        return "imap"
    if "login:" in b or "telnet" in b:
        return "telnet"
    return COMMON_PORTS.get(port, "unknown")


def grab_banner(sock, port: int) -> str:
    """Passive read first (server-speaks-first protocols), then a harmless HEAD for HTTP ports."""
    if port in TLS_PORTS:
        return ""
    data = b""
    try:
        sock.settimeout(0.6)
        data = sock.recv(512)
    except (socket.timeout, OSError):
        pass
    if not data and port in HTTP_PORTS:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\nUser-Agent: MiniVulnAssess/1.0\r\n\r\n")
            data = sock.recv(1024)
        except (socket.timeout, OSError):
            pass
    return data.decode("latin-1", errors="replace").strip()[:300]


def scan_port(ip: str, port: int, timeout: float):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            banner = grab_banner(s, port)
            return PortResult(port, "open", identify_service(port, banner), banner)
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def scan(ip: str, ports, timeout: float = 1.0, workers: int = 100, progress=None):
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i, res in enumerate(pool.map(lambda p: scan_port(ip, p, timeout), ports), 1):
            if res:
                results.append(res)
            if progress:
                progress(i, len(ports))
    return sorted(results, key=lambda r: r.port)
