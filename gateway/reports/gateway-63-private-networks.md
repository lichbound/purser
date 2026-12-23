# Gateway step 63: private networks only

2026-12-23. Decision 8 of [D36](../../docs/decisions.md#d36). No schema change and no change for agents or
devices. The live service, its state and Matt's private files were not touched.

## Why

Private-only was a convention. A gateway that accepts agents from other machines listens on every interface, so a
forwarded port or a public address on the machine was enough to reach it.

## What changed

**`purser/networks.py`** decides which source addresses may go on: loopback, private and link-local networks, and
Tailscale's `100.64.0.0/10`, in IPv4 and IPv6. The agent listener and the portal both ask it right after `accept`,
and close anything else before its TLS handshake and before it can take a connection slot. Nothing is journaled, so a
stranger can't grow the journal; `status` counts them in `refused_sources`.

**`networks` in `service.json`** adds a VPN that uses other addresses: `"networks": ["198.18.0.0/15"]`. It only adds.
An entry wider than /8 (IPv4) or /16 (IPv6), or with host bits set, stops the service from starting. `check` shows
what is accepted.

The rule holds for every service, including one configured before this step. The lab's `broker_server` has none.

## Vulnerable build

`any_network`: both listeners take a connection from any address. Caught by the public source getting a certificate
from both.

## Tests

`tests/test_networks.py` covers the ranges at their edges, mapped IPv4 addresses, and bad or internet-wide settings.
`tests/process/test_private_networks.py` runs the real service in a network namespace of its own, whose loopback
interface also holds a public, a Tailscale and a VPN address, and connects from each to both listeners. It needs
unprivileged `unshare`, and is skipped without it.

Planted bugs: 6 of 6 caught, listed in [step 64](gateway-64-setup.md#planted-bugs).

## Limits

- It backs up a firewall and doesn't replace one. A port forwarder, reverse proxy or NAT on the private network
  hides the real source.
- `100.64.0.0/10` is shared address space, not Tailscale's alone. A provider that uses it for its customers could
  put strangers in it.
- **For an upgrade:** an agent or phone that reaches the gateway from a public address stops working until its
  network is added.
