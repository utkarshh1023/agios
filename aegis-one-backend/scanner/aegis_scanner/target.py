"""Decides whether an address may be contacted. Every connection of the scanner goes through here."""

import ipaddress
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass

import dns.exception
import dns.resolver


class Refused(Exception):
    """The target must not be contacted."""


def public(address: str) -> bool:
    """Only ordinary internet addresses. Private, local, reserved and cloud-metadata addresses are not."""
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if isinstance(ip, ipaddress.IPv6Address) and (ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96")):
        return False  # these carry an IPv4 address inside, which could be a private one
    return ip.is_global and not ip.is_multicast


def lookup(name: str) -> list[str]:
    found = []
    for kind in ("A", "AAAA"):
        try:
            found += [r.address for r in dns.resolver.resolve(name, kind, lifetime=5)]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
    return found


@dataclass(frozen=True)
class Target:
    """A host name together with the one address that was checked. Connections use the address, never
    the name again, so a changed DNS answer cannot redirect a scan that has already started."""

    host: str
    address: str

    def connect(self, port: int, timeout: float = 5) -> socket.socket:
        return socket.create_connection((self.address, port), timeout=timeout)

    def tls(self, port: int = 443, context: ssl.SSLContext | None = None, timeout: float = 5) -> ssl.SSLSocket:
        raw = self.connect(port, timeout)
        try:
            return (context or ssl.create_default_context()).wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def resolve(host: str, scope_kind: str, scope_value: str, resolver: Callable[[str], list[str]] = lookup, allowed: Callable[[str], bool] = public) -> Target:
    """Checks the host against its proven scope again, then fixes one permitted address."""
    host, scope = host.rstrip(".").lower(), scope_value.rstrip(".").lower()
    if scope_kind == "domain":
        if host != scope and not host.endswith(f".{scope}"):
            raise Refused(f"{host} is outside the proven domain {scope}")
        addresses = resolver(host)
    else:
        if ipaddress.ip_address(host) not in ipaddress.ip_network(scope):
            raise Refused(f"{host} is outside the proven range {scope}")
        addresses = [host]
    if not addresses:
        raise Refused(f"{host} has no address")
    if bad := [a for a in addresses if not allowed(a)]:
        raise Refused(f"{host} points to {bad[0]}, which is not a public address")
    return Target(host, addresses[0])


def owns(domain: str, challenge: str, resolver: Callable[[str], list[str]] | None = None) -> bool:
    """True when the domain carries our TXT record."""
    def txt(name: str) -> list[str]:
        try:
            return ["".join(p.decode("utf-8", "replace") for p in r.strings) for r in dns.resolver.resolve(name, "TXT", lifetime=5)]
        except dns.exception.DNSException:
            return []
    return bool(challenge) and challenge in (resolver or txt)(domain)
