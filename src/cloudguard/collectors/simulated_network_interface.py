
from cloudguard.models.network_interface import NetworkInterface


class SimulatedNetworkInterfaceCollector:
    """Provides sample network interfaces for local testing."""

    def collect(self) -> list[NetworkInterface]:
        """Return simulated network interfaces and their security groups."""

        return [
            NetworkInterface(
                interface_id="eni-00000001",
                security_group_ids=(
                    "sg-00000000000000001",
                    "sg-00000000000000002",
                ),
            ),
            NetworkInterface(
                interface_id="eni-00000002",
                security_group_ids=(
                    "sg-00000000000000003",
                ),
            ),
        ]
