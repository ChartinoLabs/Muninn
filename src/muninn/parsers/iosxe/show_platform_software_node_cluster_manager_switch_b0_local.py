"""Parse IOS-XE local cluster manager node status."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_node_cluster_manager_switch_b0_local import (  # noqa: E501
        ShowPlatformSoftwareNodeClusterManagerSwitchB0LocalResultWithNulls,
    )


class ShowPlatformSoftwareNodeClusterManagerSwitchB0LocalResult(TypedDict):
    """Local node identity, cluster membership, and election details."""

    local_node_number: int
    node_status: NotRequired[str]
    tunnel_status: NotRequired[str]
    node_role: NotRequired[str]
    mac_address: NotRequired[str]
    slot_number: NotRequired[int]
    priority: NotRequired[int]
    leader_node: NotRequired[int]
    follower_node: NotRequired[int]
    total_nodes: NotRequired[int]


_LABELS = {
    "Local Node Number": "local_node_number",
    "Node status is": "node_status",
    "Tunnel status is": "tunnel_status",
    "Node role is": "node_role",
    "MAC address is": "mac_address",
    "Slot number is": "slot_number",
    "priority set to": "priority",
    "Leader node num is": "leader_node",
    "Follower node is": "follower_node",
    "Total node present in cluster": "total_nodes",
}
_NUMBERS = {
    "local_node_number",
    "slot_number",
    "priority",
    "leader_node",
    "follower_node",
    "total_nodes",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software node cluster-manager switch (?P<mode>\S+) B0 local",
    doc_template="show platform software node cluster-manager switch <mode> B0 local",
)
class ShowPlatformSoftwareNodeClusterManagerSwitchB0LocalParser(
    BaseParser[
        ShowPlatformSoftwareNodeClusterManagerSwitchB0LocalResult,
        "ShowPlatformSoftwareNodeClusterManagerSwitchB0LocalResultWithNulls",
    ]
):
    """Parse local cluster manager node status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareNodeClusterManagerSwitchB0LocalResult:
        """Keep the MAC address in the printed decimal octet notation."""
        fields = read_fields(cli_lines(output), _LABELS, _NUMBERS, strict=True)
        if "local_node_number" not in fields:
            raise ValueError("Missing local node number")
        return cast(ShowPlatformSoftwareNodeClusterManagerSwitchB0LocalResult, fields)
