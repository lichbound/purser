"""Which source addresses may reach the gateway (D36(8), step 63): the rule and its setting."""

import pytest

from purser import networks


@pytest.mark.parametrize("address, ok", [
    ("127.0.0.1", True), ("10.9.8.7", True), ("172.16.0.1", True), ("172.31.255.255", True), ("172.32.0.1", False),
    ("192.168.1.20", True), ("192.169.0.1", False), ("169.254.3.4", True),
    ("100.64.0.1", True), ("100.127.255.254", True), ("100.128.0.1", False), ("100.63.255.255", False),
    ("203.0.113.5", False), ("8.8.8.8", False), ("0.0.0.0", False),
    ("::1", True), ("fd7a:115c:a1e0::1", True), ("fe80::1%eth0", True), ("2001:db8::1", False),
    ("::ffff:192.168.1.20", True), ("::ffff:203.0.113.5", False), ("", False), ("nonsense", False),
])
def test_only_private_and_tailscale_sources(address, ok):
    assert networks.allowed(address) is ok


def test_an_added_network_adds_only_itself():
    added = networks.extra(["203.0.113.0/24"])
    assert networks.allowed("203.0.113.5", added) and not networks.allowed("203.0.114.5", added)
    assert networks.allowed("10.0.0.1", added)
    assert networks.extra(None) == ()


@pytest.mark.parametrize("value", ["203.0.113.0/24", [5], ["203.0.113.5/24"], ["0.0.0.0/0"], ["128.0.0.0/1"],
                                   ["::/0"], ["2000::/3"], ["not-a-network"], ["203.0.113.0/24"] * 33])
def test_a_bad_or_internet_wide_setting_is_refused(value):
    with pytest.raises(ValueError, match="networks"):
        networks.extra(value)
