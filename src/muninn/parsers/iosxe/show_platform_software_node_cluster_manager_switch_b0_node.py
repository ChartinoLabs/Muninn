"""Parse IOS-XE individual cluster manager node details."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import cli_lines, named_blocks, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_node_cluster_manager_switch_b0_node import (  # noqa: E501
        ShowPlatformSoftwareNodeClusterManagerSwitchB0NodeResultWithNulls,
    )


NodeNumber = Annotated[str, SchemaDoc("Cluster node number.")]


class ClusterNode(TypedDict, total=False):
    """State, identity, and role reported for one node."""

    node_status: str
    tunnel_status: str
    node_sudi: str
    node_name: str
    node_type: str
    node_role: str


class ShowPlatformSoftwareNodeClusterManagerSwitchB0NodeResult(TypedDict):
    """Cluster members keyed by node number."""

    nodes: dict[NodeNumber, ClusterNode]


_NODE = re.compile(r"Node number is:\s*(\d+)")
_LABELS = {
    "Node status is": "node_status",
    "Tunnel status is": "tunnel_status",
    "Node Sudi is": "node_sudi",
    "Node Name is": "node_name",
    "Node type is": "node_type",
    "Node role is": "node_role",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software "
    r"node cluster-manager switch (?P<mode>\S+) B0 node (?P<node>\d+)",
    doc_template="show platform software node cluster-manager "
    "switch <mode> B0 node <node>",
)
class ShowPlatformSoftwareNodeClusterManagerSwitchB0NodeParser(
    BaseParser[
        ShowPlatformSoftwareNodeClusterManagerSwitchB0NodeResult,
        "ShowPlatformSoftwareNodeClusterManagerSwitchB0NodeResultWithNulls",
    ]
):
    """Parse individual cluster manager node details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareNodeClusterManagerSwitchB0NodeResult:
        """Retain both tokens of the SUDI and name as printed."""
        nodes: dict[str, ClusterNode] = {}
        for number, lines in named_blocks(cli_lines(output), _NODE).items():
            fields = read_fields(lines, _LABELS, set(), strict=True)
            if not fields:
                raise ValueError(f"Missing details for node {number}")
            nodes[number] = cast(ClusterNode, fields)
        return {"nodes": nodes}
