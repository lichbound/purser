"""Private networks only (D36(8), step 63): which source addresses may reach the gateway.

The agent listener and the portal take connections from this machine, private and
link-local networks, and Tailscale's range, and close any other before its TLS
handshake. A VPN that uses other addresses is named in `service.json`:

    "networks": ["198.18.0.0/15"]

An entry only adds, and none may be wider than /8 (IPv4) or /16 (IPv6), so a slip can't
open the gateway to the internet. This backs up a firewall and doesn't replace one: a
port forwarder or proxy on a private network hides the real source.
"""

from __future__ import annotations

import ipaddress

PRIVATE = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "100.64.0.0/10",  # Tailscale (shared address space, RFC 6598)
    "::1/128", "fc00::/7", "fe80::/10"))
WIDEST = {4: 8, 6: 16}
MAX_EXTRA = 32


def extra(value) -> tuple:
    """Check service.json's `networks`. None: nothing added."""
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > MAX_EXTRA or not all(isinstance(n, str) for n in value):
        raise ValueError(f"networks: a list of at most {MAX_EXTRA} networks, like \"198.18.0.0/15\"")
    out = []
    for text in value:
        try:
            net = ipaddress.ip_network(text)
        except ValueError as exc:
            raise ValueError(f"networks: {exc}") from None
        if net.prefixlen < WIDEST[net.version]:
            raise ValueError(f"networks: {text} is wider than /{WIDEST[net.version]}; name the VPN's own range")
        out.append(net)
    return tuple(out)


def allowed(address: str, added=()) -> bool:
    """Whether a connection from `address` (as accept() gives it) may go on."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return any(ip.version == net.version and ip in net for net in (*PRIVATE, *added))
