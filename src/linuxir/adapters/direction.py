"""Classify endpoint pairs using the case boundary or explicit Zeek locality."""

from ipaddress import IPv4Network, IPv6Network, ip_address

type Networks = tuple[IPv4Network | IPv6Network, ...]


def direction(
    source: str,
    destination: str,
    networks: Networks,
    *,
    locality: tuple[object, object] | None = None,
) -> str:
    """Treat incomplete Zeek flags and disagreements as unknown."""
    if not source or not destination:
        return "unknown"
    if locality is not None and not all(isinstance(flag, bool) for flag in locality):
        return "unknown"
    try:
        src, dst = ip_address(source), ip_address(destination)
    except ValueError:
        return "unknown"
    if src.version != dst.version:
        return "unknown"
    if networks:
        if not any(net.version == src.version for net in networks):
            return "unknown"
        pair = (any(src in net for net in networks), any(dst in net for net in networks))
        if locality is not None and locality != pair:
            return "unknown"
        locality = pair
    if locality == (True, False):
        return "outbound"
    if locality == (False, True):
        return "inbound"
    if locality == (True, True):
        return "internal"
    return "unknown"
