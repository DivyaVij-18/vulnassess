"""Target validation: the tool only ever scans ONE explicitly named host.

Safety rules
  * No CIDR ranges / multiple targets - exactly one host.
  * Loopback and private (RFC1918) addresses are allowed by default (lab use).
  * Public addresses are refused unless the user passes --authorized, confirming
    they own the system or have written permission to test it.
"""
import ipaddress
import socket


class TargetError(Exception):
    pass


def resolve_target(target: str):
    target = (target or "").strip()
    if not target:
        raise TargetError("No target given.")
    if any(c in target for c in "/ ,;"):
        raise TargetError("Only a single IP address or hostname is allowed (no ranges or lists).")
    try:
        ip = str(ipaddress.ip_address(target))
        return target, ip
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(target, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror:
        raise TargetError(f"Could not resolve hostname '{target}'.")
    return target, infos[0][4][0]


def is_lab_address(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return addr.is_loopback or addr.is_private or addr.is_link_local


def validate_target(target: str, authorized: bool = False):
    """Return (host, ip) or raise TargetError."""
    host, ip = resolve_target(target)
    addr = ipaddress.ip_address(ip)
    if addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        raise TargetError(f"{ip} is not a valid scan target.")
    if not is_lab_address(ip) and not authorized:
        raise TargetError(
            f"{ip} is a public address. Scan it only if you own it or have written permission, "
            "then re-run with --authorized."
        )
    return host, ip
