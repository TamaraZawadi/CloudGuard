from cloudguard.rules.network_rules import is_public_cidr


def test_detects_public_ipv4_network():
    assert is_public_cidr("0.0.0.0/0") is True


def test_detects_public_ipv6_network():
    assert is_public_cidr("::/0") is True


def test_rejects_restricted_network():
    assert is_public_cidr("10.0.1.0/24") is False


def test_handles_invalid_cidr():
    assert is_public_cidr("invalid-network") is False


def test_none_cidr_is_not_public():
    assert is_public_cidr(None) is False


def test_empty_cidr_is_not_public():
    assert is_public_cidr("") is False


def test_invalid_cidr_is_not_public():
    assert is_public_cidr("not-a-cidr") is False