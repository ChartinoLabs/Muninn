"""Parse IOS-XE show service-insertion type appqoe service-node-group output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import (
    PERCENT,
    NodeAddress,
    NodeGroup,
    Optimizer,
    counters,
    field_name,
    properties,
)
from ._fields import add, is_placeholder
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_service_insertion_type_appqoe_service_node_group import (  # noqa: E501
        ShowServiceInsertionTypeAppqoeServiceNodeGroupResultWithNulls,
    )


class HealthMarker(TypedDict):
    """Load state and percentage for one application optimizer."""

    load_state: NotRequired[str]
    load_percent: NotRequired[int]


class ClusterProtocol(TypedDict):
    """Cluster version, incarnation, and sequence numbers."""

    vpath_version: NotRequired[int]
    bitmap_received: NotRequired[int]
    incarnation_number: NotRequired[int]
    last_sent_sequence_number: NotRequired[int]
    last_received_sequence_number: NotRequired[int]
    last_received_ack_number: NotRequired[int]


class ServiceNode(TypedDict):
    """Membership, status, protocol, and optimizer health for one node."""

    auto_discovered: NotRequired[bool]
    sn_belongs_to_sng: NotRequired[str]
    current_status_of_sn: NotRequired[str]
    system_ip: NotRequired[str]
    site_id: NotRequired[int]
    error: NotRequired[str]
    time_current_status_was_reached: NotRequired[str]
    cluster_protocol: NotRequired[ClusterProtocol]
    health_markers: NotRequired[dict[Optimizer, HealthMarker]]


class ServiceNodeGroup(TypedDict):
    """Group context, reported member count, and individual nodes."""

    service_context: NotRequired[str]
    member_service_node_count: NotRequired[int]
    service_nodes: NotRequired[dict[NodeAddress, ServiceNode]]


class ShowServiceInsertionTypeAppqoeServiceNodeGroupResult(TypedDict):
    """AppQoE service node groups by name."""

    service_node_groups: dict[NodeGroup, ServiceNodeGroup]


def _protocol(lines: Lines) -> ClusterProtocol:
    protocol = ClusterProtocol()
    if version := lines.take(
        rf"Cluster protocol VPATH version\s*:\s*{NUMBER}"
        rf"(?: \(Bitmap recvd: {NUMBER}\))?"
    ):
        if version[1]:
            protocol["vpath_version"] = int(version[1])
        if version[2]:
            protocol["bitmap_received"] = int(version[2])
    rows = []
    while row := lines.take(r"Cluster protocol (.+)"):
        if field_name(row[1].partition(":")[0]) in {"vpath_version", "bitmap_received"}:
            raise ValueError(f"Invalid or duplicate VPATH version: {row[0]}")
        rows.append(row[0])
    if rows:
        counts = counters(rows, ClusterProtocol, prefix="Cluster protocol ")
        protocol.update(cast(ClusterProtocol, counts))
    return protocol


def _markers(lines: Lines) -> dict[str, HealthMarker]:
    lines.expect(r"AO\s+Load State")
    markers: dict[str, HealthMarker] = {}
    while lines.rows and not lines.next_line.startswith("Service Node "):
        row = lines.expect(rf"(\S+(?: \S+)*)\s{{2,}}([^%]+?)(?:\s+{PERCENT})?")
        marker = HealthMarker()
        if not is_placeholder(row[2]):
            marker["load_state"] = row[2]
        if row[3]:
            marker["load_percent"] = int(row[3])
        add(markers, row[1], marker, row[0])
    if not markers:
        raise ValueError(f"Missing health markers before: {lines.next_line}")
    return markers


def _node(lines: Lines) -> ServiceNode:
    node = cast(ServiceNode, properties(lines, ServiceNode))
    if lines.next_line.startswith("Cluster protocol "):
        node["cluster_protocol"] = _protocol(lines)
    if lines.take("Health Markers:"):
        node["health_markers"] = _markers(lines)
    return node


def _group(lines: Lines) -> ServiceNodeGroup:
    group = cast(ServiceNodeGroup, properties(lines, ServiceNodeGroup))
    while row := lines.take(rf"Service Node \(SN\)\s*:\s*({IPV4_ADDRESS})"):
        add(group.setdefault("service_nodes", {}), row[1], _node(lines), row[0])
    return group


@register(
    OS.CISCO_IOSXE,
    r"show service-insertion type appqoe service-node-group (?P<name>[^\s|]+)",
    doc_template="show service-insertion type appqoe service-node-group <name>",
)
@register(OS.CISCO_IOSXE, "show service-insertion type appqoe service-node-group")
class ShowServiceInsertionTypeAppqoeServiceNodeGroupParser(
    BaseParser[
        ShowServiceInsertionTypeAppqoeServiceNodeGroupResult,
        "ShowServiceInsertionTypeAppqoeServiceNodeGroupResultWithNulls",
    ]
):
    """Parse show service-insertion type appqoe service-node-group."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowServiceInsertionTypeAppqoeServiceNodeGroupResult:
        """Read show service-insertion type appqoe service-node-group output."""
        command = r"show service-insertion type appqoe service-node-group(?: \S+)?"
        # The AO column ends at position 16. Rejoin a wrapped load only
        # when it starts beyond that column on the continuation line.
        output = re.sub(
            r"(?m)^([ \t]*\S{16,})[ \t]*\r?\n[ \t]{17,}(?=\S)", r"\1  ", output
        )
        lines = Lines(output, command)
        result = ShowServiceInsertionTypeAppqoeServiceNodeGroupResult(
            service_node_groups={}
        )
        while lines.rows:
            row = lines.expect(r"Service Node Group name\s*:\s*(\S+)")
            add(result["service_node_groups"], row[1], _group(lines), row[0])
        return result
