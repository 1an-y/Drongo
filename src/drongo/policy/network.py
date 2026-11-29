"""Lexical parsing and matching of outbound destination rules."""

from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address, ip_network

from drongo.policy.parameters import normalize_host


@dataclass(frozen=True, slots=True)
class EgressAllowlist:
    entries: tuple[str, ...]

    @classmethod
    def parse(cls, entries: tuple[str, ...]) -> 'EgressAllowlist':
        if len(entries) > 128:
            raise ValueError('egress_allowlist accepts at most 128 entries.')
        normalized = set()
        for entry in entries:
            if '/' in entry:
                if '%' in entry or not entry.partition('/')[2].isascii() or not entry.partition('/')[2].isdecimal():
                    raise ValueError('Invalid egress CIDR.')
                try:
                    normalized.add(str(ip_network(entry, strict=True)))
                except ValueError:
                    raise ValueError('Invalid egress CIDR.') from None
                continue
            host = normalize_host(entry.removeprefix('*.'))
            if host is None or ':' in host or host.rsplit('.', 1)[-1].isdigit():
                raise ValueError('Invalid egress domain. Use CIDR for IP addresses.')
            if entry.startswith('*.') and '.' not in host:
                raise ValueError('Egress wildcard requires a multi-label domain.')
            normalized.add('*.' + host if entry.startswith('*.') else host)
        return cls(tuple(sorted(normalized)))

    def tighten(self, overlay: 'EgressAllowlist') -> 'EgressAllowlist':
        if any(not any(_covers(base, item) for base in self.entries) for item in overlay.entries):
            raise ValueError('Workspace egress allowlist may only narrow service entries.')
        if overlay.entries and any(
            any(('/' in item) == cidr for item in self.entries)
            and not any(('/' in item) == cidr for item in overlay.entries)
            for cidr in (True, False)
        ):
            raise ValueError('Workspace egress allowlist must retain both configured rule kinds, or deny all.')
        return overlay

    def permits(self, host: str, addresses: tuple[str, ...]) -> bool:
        canonical = normalize_host(host)
        if canonical is None or not self.entries:
            return False
        domains = tuple(item for item in self.entries if '/' not in item)
        networks = tuple(ip_network(item) for item in self.entries if '/' in item)
        try:
            literal = ip_address(canonical)
        except ValueError:
            literal = None
        if literal is None and domains and not any(_covers(domain, canonical) for domain in domains):
            return False
        if literal is not None and not networks:
            return False
        if not networks or not addresses:
            return True
        for value in addresses:
            address = ip_address(value)
            if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            if not any(address in network for network in networks):
                return False
        return True


def _covers(outer: str, inner: str) -> bool:
    if outer == inner:
        return True
    if '/' in outer and '/' in inner:
        base, candidate = ip_network(outer), ip_network(inner)
        return base.version == candidate.version and candidate.subnet_of(base)
    return outer.startswith('*.') and '/' not in inner and inner.endswith(outer[1:])
