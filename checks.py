"""Predefined, rule-based security checks run against the scan results."""
import ftplib
import re

from .http_checks import check_http, check_tls
from .models import Finding

# service -> (severity, title, why, recommendation)
RISKY_SERVICES = {
    "telnet": ("High", "Telnet service exposed",
               "Telnet sends usernames, passwords and data in clear text and can be sniffed on the network.",
               "Disable Telnet and use SSH instead."),
    "ftp": ("Medium", "FTP service exposed",
            "FTP transmits credentials and data unencrypted.",
            "Replace with SFTP/FTPS, or restrict access with a firewall."),
    "smb": ("High", "SMB file sharing exposed",
            "SMB has a long history of critical vulnerabilities and should not be reachable from untrusted networks.",
            "Block port 445 at the firewall; keep the system patched."),
    "msrpc": ("Medium", "Windows RPC endpoint exposed",
              "Exposes Windows RPC services that are frequently targeted.", "Restrict with a host firewall."),
    "netbios-ssn": ("Medium", "NetBIOS session service exposed",
                    "Can leak host/share information and is commonly abused for lateral movement.",
                    "Disable NetBIOS over TCP/IP or block port 139."),
    "rdp": ("Medium", "Remote Desktop (RDP) exposed",
            "Internet/LAN-exposed RDP is a common brute-force and exploit target.",
            "Require VPN or NLA, enforce strong passwords/MFA, restrict by IP."),
    "vnc": ("Medium", "VNC remote desktop exposed",
            "VNC often uses weak authentication and weak/no encryption.",
            "Tunnel over SSH/VPN or disable."),
    "docker": ("High", "Docker API exposed without TLS",
               "The unencrypted Docker daemon port can give full control of the host.",
               "Never expose port 2375; use the local socket or TLS-protected 2376."),
    "redis": ("High", "Redis exposed",
              "Redis has no authentication by default and is often exposed by mistake.",
              "Bind to localhost, enable 'requirepass', firewall the port."),
    "mongodb": ("High", "MongoDB exposed",
                "Databases directly reachable on the network are frequently accessed without authentication.",
                "Bind to localhost/private network and enable authentication."),
    "elasticsearch": ("High", "Elasticsearch exposed",
                      "The REST API may allow reading or deleting data without authentication.",
                      "Enable security features and restrict network access."),
    "mysql": ("Medium", "MySQL database exposed", "Database ports should not be reachable by untrusted hosts.",
              "Bind to localhost/private network and restrict with a firewall."),
    "postgresql": ("Medium", "PostgreSQL database exposed", "Database ports should not be reachable by untrusted hosts.",
                   "Restrict listen_addresses and pg_hba.conf."),
    "mssql": ("Medium", "MS SQL Server exposed", "Database ports should not be reachable by untrusted hosts.",
              "Restrict with a firewall."),
    "oracle": ("Medium", "Oracle listener exposed", "Database ports should not be reachable by untrusted hosts.",
               "Restrict with a firewall."),
    "rpcbind": ("Low", "RPC portmapper exposed", "Reveals which RPC services run on the host.",
                "Disable rpcbind if NFS/NIS is not needed."),
    "smtp": ("Informational", "SMTP mail service detected", "A mail server is reachable; verify it is intended and not an open relay.",
             "Restrict relaying and require authentication."),
    "pop3": ("Medium", "POP3 (cleartext) mail service exposed", "POP3 on its plain port sends credentials unencrypted.",
             "Use POP3S (995) or IMAPS (993)."),
    "imap": ("Low", "IMAP (cleartext) mail service exposed", "IMAP on its plain port may send credentials unencrypted.",
             "Enforce STARTTLS or use IMAPS (993)."),
    "dns": ("Informational", "DNS service detected", "Verify recursion is disabled for outside clients.",
            "Disable open recursion; restrict zone transfers."),
}

VERSION_RE = re.compile(r"[A-Za-z][\w\-\.]*[/_ ]v?(\d+\.\d+[\w\.\-]*)")


def check_exposed_services(ports):
    out = []
    for p in ports:
        rule = RISKY_SERVICES.get(p.service)
        if rule:
            sev, title, why, fix = rule
            out.append(Finding(title, sev, "Exposed Service", f"Port {p.port}/tcp is open ({p.service}). {why}", fix, p.port))
    return out


def check_banners(ports):
    out = []
    for p in ports:
        first_line = p.banner.splitlines()[0] if p.banner else ""
        if p.service == "http":
            continue  # handled by the HTTP checks (Server header)
        if first_line and VERSION_RE.search(first_line):
            out.append(Finding("Service version disclosure", "Low", "Information Disclosure",
                               f"Port {p.port} banner reveals software/version: '{first_line[:80]}'.",
                               "Reduce or remove version strings from service banners.", p.port))
        if p.service == "ssh":
            if first_line.startswith("SSH-1."):
                out.append(Finding("SSH protocol version 1 supported", "High", "Insecure Configuration",
                                   f"Port {p.port} advertises SSH protocol 1, which is cryptographically broken.",
                                   "Allow only SSH protocol 2.", p.port))
            m = re.search(r"OpenSSH[_ ](\d+)\.(\d+)", first_line)
            if m and (int(m.group(1)), int(m.group(2))) < (7, 4):
                out.append(Finding("Outdated OpenSSH version", "Medium", "Outdated Software",
                                   f"Banner shows OpenSSH {m.group(1)}.{m.group(2)}, which is old and has known vulnerabilities (heuristic check).",
                                   "Upgrade OpenSSH to a supported release.", p.port))
    return out


def check_anonymous_ftp(ip, ports):
    """Try the standard 'anonymous' login - a classic misconfiguration check."""
    out = []
    for p in ports:
        if p.service != "ftp":
            continue
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, p.port, timeout=4)
            ftp.login("anonymous", "assessment@example.com")
            ftp.quit()
            out.append(Finding("Anonymous FTP login allowed", "High", "Insecure Configuration",
                               f"Port {p.port} accepted the 'anonymous' account, so anyone can access files.",
                               "Disable anonymous access unless explicitly required.", p.port))
        except (ftplib.all_errors, OSError):
            pass
    return out


def check_http_services(host, ip, ports):
    out = []
    open_nums = {p.port for p in ports}
    for p in ports:
        banner_http = p.banner.lower().startswith("http/")
        if p.service in ("http", "https") or banner_http or p.port in (443, 8443):
            scheme = "https" if p.service == "https" or p.port in (443, 8443) else "http"
            out += check_http(host, ip, p.port, scheme)
            if scheme == "https":
                out += check_tls(host, ip, p.port)
            elif p.port == 80 and 443 not in open_nums:
                out.append(Finding("HTTP without HTTPS", "Low", "HTTP",
                                   "Port 80 is open but no HTTPS (443) service was found; traffic is unencrypted.",
                                   "Deploy TLS and redirect HTTP to HTTPS.", 80))
    return out


def check_attack_surface(ports):
    if len(ports) > 10:
        return [Finding("Large number of open ports", "Low", "Network Exposure",
                        f"{len(ports)} open ports were found, which increases the attack surface.",
                        "Close or firewall every service that is not required.")]
    if not ports:
        return [Finding("No open ports found in scanned range", "Informational", "Network Exposure",
                        "None of the scanned ports accepted a connection (or they are filtered).",
                        "No action needed; widen the port range for a deeper check.")]
    return []


def run_checks(host, ip, ports):
    findings = []
    findings += check_exposed_services(ports)
    findings += check_banners(ports)
    findings += check_anonymous_ftp(ip, ports)
    findings += check_http_services(host, ip, ports)
    findings += check_attack_surface(ports)
    return findings
