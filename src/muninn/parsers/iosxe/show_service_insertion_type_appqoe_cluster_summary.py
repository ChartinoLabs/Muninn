"""Parse IOS-XE show service-insertion type appqoe cluster-summary output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_SPACE
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._appqoe import NodeAddress, NodeGroup, properties
from ._fields import CELL, add, counter_value, is_placeholder
from ._security import PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_service_insertion_type_appqoe_cluster_summary import (
        ShowServiceInsertionTypeAppqoeClusterSummaryResultWithNulls,
    )

ContextName = Annotated[str, SchemaDoc("Service context name.")]
ControllerGroup = Annotated[str, SchemaDoc("Service controller group name.")]


class ControllerAddress(TypedDict):
    """Controller address in a reported VRF."""

    ip: NotRequired[str]


class Controller(TypedDict):
    """Controller IP addresses, with a VRF when printed, and site information."""

    ip: NotRequired[str]
    vrfs: NotRequired[dict[VrfName, ControllerAddress]]
    system_ip: NotRequired[str]
    site_id: NotRequired[int]


class Node(TypedDict):
    """Node identity, status, and error text from the group table."""

    system_ip: NotRequired[str]
    site_id: NotRequired[int]
    status: NotRequired[str]
    error: NotRequired[str]


class Group(TypedDict):
    """Service node group identifier and members."""

    id: NotRequired[str]
    service_nodes: NotRequired[dict[NodeAddress, Node]]


class Context(TypedDict):
    """Cluster settings, controller groups, and node groups."""

    enabled: NotRequired[bool]
    cluster_type: NotRequired[str]
    service_controller_groups: NotRequired[dict[ControllerGroup, Controller]]
    service_node_groups: NotRequired[dict[NodeGroup, Group]]


class ShowServiceInsertionTypeAppqoeClusterSummaryResult(TypedDict):
    """AppQoE cluster summaries by service context."""

    service_contexts: dict[ContextName, Context]


def _controller(lines: Lines) -> Controller:
    controller = Controller()
    unqualified = False
    ip = rf"({IPV4_ADDRESS}|{PLACEHOLDER})"
    while row := lines.take(
        rf"Service Controller IP\s*:\s*{ip}?(?:\s+VRF\s*:\s*({CELL}))?"
    ):
        if row[2] and has_value(row[2]):
            address = ControllerAddress()
            if row[1] and has_value(row[1]):
                address["ip"] = row[1]
            add(controller.setdefault("vrfs", {}), row[2], address, row[0])
        else:
            if unqualified:
                raise ValueError(f"Duplicate controller IP: {row[0]}")
            unqualified = True
            if row[1] and has_value(row[1]):
                controller["ip"] = row[1]
    if system_ip := lines.value(rf"Service Controller System IP\s*:\s*{ip}?"):
        controller["system_ip"] = system_ip
    if (site := lines.number(r"Service Controller Site ID\s*:\s*(.*)")) is not None:
        controller["site_id"] = site
    return controller


def _nodes(lines: Lines) -> dict[str, Node]:
    lines.expect(SEPARATOR_DASH_SPACE)
    lines.expect(
        r"\|\s*Service Node IP\s*\|\s*System IP\s*\|\s*Site Id\s*\|\s*Status"
        r"\s*\|\s*Error\s*\|"
    )
    lines.expect(SEPARATOR_DASH_SPACE)
    nodes: dict[str, Node] = {}
    while lines.next_line.startswith("|"):
        row = lines.expect(
            rf"\|\s*({IPV4_ADDRESS})\s*\|\s*({IPV4_ADDRESS}|{PLACEHOLDER})?\s*\|"
            r"\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|"
        )
        node = Node()
        if row[2] and has_value(row[2]):
            node["system_ip"] = row[2]
        if (site := counter_value(row[3], row[0])) is not None:
            node["site_id"] = site
        if not is_placeholder(row[4]):
            node["status"] = row[4]
        if not is_placeholder(row[5]):
            node["error"] = row[5]
        add(nodes, row[1], node, row[0])
        lines.expect(SEPARATOR_DASH_SPACE)
    if not nodes:
        raise ValueError(f"Missing service node rows before: {lines.next_line}")
    return nodes


def _context(lines: Lines) -> Context:
    context = cast(Context, properties(lines, Context))
    while row := lines.take(r"Service Controller Group\s*:\s*(\S+)"):
        add(
            context.setdefault("service_controller_groups", {}),
            row[1],
            _controller(lines),
            row[0],
        )
    while row := lines.take(r"Service Node Group\s*:\s*(\S+)(?:\s+ID:\s*(\S+))?"):
        group = Group()
        identifier = row[2] or lines.value(r"ID:\s*(\S+)")
        if identifier and not is_placeholder(identifier):
            group["id"] = identifier
        if lines.next_line.startswith("-"):
            group["service_nodes"] = _nodes(lines)
        add(context.setdefault("service_node_groups", {}), row[1], group, row[0])
    return context


@register(OS.CISCO_IOSXE, "show service-insertion type appqoe cluster-summary")
class ShowServiceInsertionTypeAppqoeClusterSummaryParser(
    BaseParser[
        ShowServiceInsertionTypeAppqoeClusterSummaryResult,
        "ShowServiceInsertionTypeAppqoeClusterSummaryResultWithNulls",
    ]
):
    """Parse show service-insertion type appqoe cluster-summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowServiceInsertionTypeAppqoeClusterSummaryResult:
        """Read show service-insertion type appqoe cluster-summary output."""
        lines = Lines(output, cls.command)
        result = ShowServiceInsertionTypeAppqoeClusterSummaryResult(service_contexts={})
        while lines.rows:
            row = lines.expect(r"Service Context\s*:\s*(\S+)")
            add(result["service_contexts"], row[1], _context(lines), row[0])
        return result
