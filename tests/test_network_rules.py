from cloudguard.rules.network_rules import is_public_cidr


def test_detects_public_ipv4_network():
    assert is_public_cidr("0.0.0.0/0") is True


def test_detects_public_ipv6_network():
    assert is_public_cidr("::/0") is True


def test_rejects_restricted_network():
    assert is_public_cidr("10.0.1.0/24") is False


def test_handles_invalid_cidr():
    assert is_public_cidr("invalid-network") is False
    