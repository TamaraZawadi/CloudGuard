import ipaddress


# Networks that allow access from the entire internet.
PUBLIC_CIDRS = frozenset({
    "0.0.0.0/0",
    "::/0",
})


# Ports associated with sensitive administrative and database services.
SENSITIVE_PORTS = {
    22: {"service": "SSH", "protocols": {"tcp"}},
    3389: {"service": "RDP", "protocols": {"tcp", "udp"}},
    3306: {"service": "MySQL", "protocols": {"tcp"}},
    5432: {"service": "PostgreSQL", "protocols": {"tcp"}},
    1433: {"service": "Microsoft SQL Server", "protocols": {"tcp"}},
    27017: {"service": "MongoDB", "protocols": {"tcp"}},
    53: {"service": "DNS", "protocols": {"udp"}},
    123: {"service": "NTP", "protocols": {"udp"}},
    161: {"service": "SNMP", "protocols": {"udp"}},
    1900: {"service": "SSDP", "protocols": {"udp"}},
}

# Public web services that may be intentionally accessible.
PUBLIC_WEB_PORTS = {
    80: "HTTP",
    443: "HTTPS",
}

# IP protocols that do not use TCP or UDP ports.
NON_PORT_PROTOCOLS = {
    "47": "GRE",
    "50": "ESP",
    "51": "AH",
}

CWE_REFERENCES = {
    "public_network_exposure": {
        "id": "CWE-668",
        "name": "Exposure of Resource to Wrong Sphere",
    },
}

def is_public_cidr(cidr: str | None) -> bool:
    """Check whether a CIDR allows access from the entire internet."""

    if not cidr:
        return False

    try:
        network = ipaddress.ip_network(cidr, strict=False)
        return str(network) in PUBLIC_CIDRS
    except ValueError:
        return False