"""Basic HTTP / TLS security checks (read-only: one GET request per web port)."""
import http.client
import re
import socket
import ssl
import time

from .models import Finding

SECURITY_HEADERS = {
    "Content-Security-Policy": ("Medium", "Helps prevent cross-site scripting (XSS) and data injection.",
                                "Add a Content-Security-Policy header that restricts allowed sources."),
    "X-Content-Type-Options": ("Low", "Stops browsers from MIME-sniffing responses.",
                               "Add 'X-Content-Type-Options: nosniff'."),
    "Referrer-Policy": ("Low", "Controls how much URL information is leaked to other sites.",
                        "Add e.g. 'Referrer-Policy: strict-origin-when-cross-origin'."),
}


def _fetch(ip, port, scheme, timeout=4):
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE   # we only read headers; trust is checked in check_tls()
        conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        conn.request("GET", "/", headers={"User-Agent": "MiniVulnAssess/1.0", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(20000).decode("latin-1", errors="replace")
        return resp, body
    finally:
        conn.close()


def check_http(host, ip, port, scheme):
    findings = []
    try:
        resp, body = _fetch(ip, port, scheme)
    except (OSError, http.client.HTTPException):
        return findings
    headers = {k.lower(): v for k, v in resp.getheaders()}
    where = f"{scheme}://{host}:{port}/"

    for name, (sev, why, fix) in SECURITY_HEADERS.items():
        if name.lower() not in headers:
            findings.append(Finding(f"Missing security header: {name}", sev, "HTTP",
                                    f"{where} did not send {name}. {why}", fix, port))

    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
        findings.append(Finding("Missing clickjacking protection", "Medium", "HTTP",
                                f"{where} sends neither X-Frame-Options nor CSP frame-ancestors, so it may be framed by other sites.",
                                "Add 'X-Frame-Options: DENY' or CSP 'frame-ancestors'.", port))

    if scheme == "https" and "strict-transport-security" not in headers:
        findings.append(Finding("Missing HSTS header", "Medium", "HTTP",
                                f"{where} does not send Strict-Transport-Security, so downgrade attacks are easier.",
                                "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.", port))

    for hdr in ("server", "x-powered-by"):
        val = headers.get(hdr, "")
        if re.search(r"\d+\.\d+", val):
            findings.append(Finding(f"Version disclosure in '{hdr}' header", "Low", "Information Disclosure",
                                    f"{where} reveals software and version: '{val}'. Attackers use this to look up known CVEs.",
                                    "Hide version details (e.g. ServerTokens Prod in Apache, server_tokens off in Nginx).", port))

    for cookie in resp.msg.get_all("Set-Cookie") or []:
        lower, cname = cookie.lower(), cookie.split("=")[0]
        missing = []
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if scheme == "https" and "secure" not in lower:
            missing.append("Secure")
        if missing:
            findings.append(Finding(f"Cookie '{cname}' missing {'/'.join(missing)} flag", "Low", "HTTP",
                                    f"The cookie '{cname}' set by {where} lacks: {', '.join(missing)}.",
                                    "Set HttpOnly (and Secure on HTTPS) plus SameSite on session cookies.", port))

    if re.search(r"<title>\s*Index of /", body, re.I):
        findings.append(Finding("Directory listing enabled", "Medium", "HTTP",
                                f"{where} returns an auto-generated directory index, exposing file names.",
                                "Disable directory indexing (Options -Indexes in Apache, autoindex off in Nginx).", port))
    return findings


def check_tls(host, ip, port):
    """Certificate validity: trusted? expired? expiring soon?"""
    findings = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=4) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
                if days < 0:
                    findings.append(Finding("TLS certificate expired", "High", "TLS",
                                            f"The certificate on port {port} expired {abs(int(days))} days ago.",
                                            "Renew the certificate.", port))
                elif days < 30:
                    findings.append(Finding("TLS certificate expires soon", "Low", "TLS",
                                            f"The certificate on port {port} expires in {int(days)} days.",
                                            "Renew the certificate and consider automated renewal.", port))
    except ssl.SSLCertVerificationError as e:
        msg = e.verify_message or str(e)
        sev = "High" if "expired" in msg.lower() else "Medium"
        findings.append(Finding("TLS certificate not trusted", sev, "TLS",
                                f"Certificate validation failed on port {port}: {msg}. Common causes: self-signed, expired, or hostname mismatch.",
                                "Install a certificate from a trusted CA that matches the hostname.", port))
    except (ssl.SSLError, OSError, KeyError):
        pass
    return findings
