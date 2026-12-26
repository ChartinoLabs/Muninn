"""Parse IOS-XE operational SVL and DAD ports."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines, is_placeholder, sparse_row
from ._security import NUMBER, PLACEHOLDER, Lines
from .show_platform_software_bp_crimson_content_config import port_row
from .show_platform_software_tdl_database_content_bp_config import NodeId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_bp_crimson_content_oper import (
        ShowBpCrimsonContentOperResultWithNulls,
    )


class Port(TypedDict, total=False):
    """Port state and physical location."""

    link: str
    if_id: str
    status: str
    prot: str
    speed_gbps: int
    sync: str
    svl_state: str
    slot: str
    bay: str
    port: str
    type: str


class OperationalNode(TypedDict, total=False):
    """Operational node settings and port tables."""

    priority: int
    negotiation_state: str
    domain: str
    mode: str
    svl_ports: dict[InterfaceName, Port]
    dad_ports: dict[InterfaceName, Port]


class ShowBpCrimsonContentOperResult(TypedDict):
    """Operational state by BP node."""

    nodes: dict[NodeId, OperationalNode]


def _ports(lines: Lines) -> dict[str, Port]:
    heading = lines.expect(
        r"Interface\s+Link\s+if_id\s+Status\s+Prot\s+Speed\s+Sync\s+"
        r"SVLState\s+Slot:Bay:Port\s+Type"
    )
    ports: dict[str, Port] = {}
    while lines.rows and not re.fullmatch(
        r"Oper DAD Ports:|Node\s+Priority\s+Negotiation State", lines.next_line
    ):
        cell = rf"({PLACEHOLDER}|\S+)"
        row = port_row(
            lines,
            heading[0],
            r"(\S+)"
            + rf"\s+{cell}" * 7
            + rf"\s+(?:(\d+):(\d+):(\d+)|{PLACEHOLDER})\s+{cell}",
        )
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        keys = (
            "link",
            "if_id",
            "status",
            "prot",
            "speed",
            "sync",
            "svl_state",
            "slot",
            "bay",
            "port",
            "type",
        )
        fields = {
            k: v
            for k, v in zip(keys, row.groups()[1:], strict=True)
            if v and not is_placeholder(v)
        }
        port = cast(Port, fields)
        if speed := fields.pop("speed", None):
            if not (match := re.fullmatch(r"(\d+)gbps", speed, re.I)):
                raise ValueError(f"Invalid port speed: {row[0]}")
            port["speed_gbps"] = int(match[1])
        add(ports, name, port, row[0])
    return ports


def _node(lines: Lines, priority: re.Match[str]) -> OperationalNode:
    node = OperationalNode()
    if priority[2]:
        node["priority"] = int(priority[2])
    if not is_placeholder(priority[3]):
        node["negotiation_state"] = priority[3]
    lines.expect(r"Node\s+Domain\s+Mode")
    if lines.rows:
        lines.rows[0] = sparse_row(lines.next_line, (7, 17))
    domain = lines.expect(rf"(\d+)\s+({PLACEHOLDER}|\S+)\s+(.+)")
    if priority[1] != domain[1]:
        raise ValueError(f"Conflicting BP nodes: {domain[0]}")
    if not is_placeholder(domain[2]):
        node["domain"] = domain[2]
    if not is_placeholder(domain[3]):
        node["mode"] = domain[3]
    if lines.take("Oper SVL Ports:"):
        node["svl_ports"] = _ports(lines)
    if lines.take("Oper DAD Ports:"):
        node["dad_ports"] = _ports(lines)
    return node


@register(OS.CISCO_IOSXE, "show platform software bp crimson content oper")
class ShowBpCrimsonContentOperParser(
    BaseParser[
        ShowBpCrimsonContentOperResult, "ShowBpCrimsonContentOperResultWithNulls"
    ]
):
    """Parse operational SVL and DAD ports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBpCrimsonContentOperResult:
        """Read operational SVL and DAD ports."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowBpCrimsonContentOperResult(nodes={})
        while lines.rows:
            lines.expect(r"Node\s+Priority\s+Negotiation State")
            priority = lines.expect(rf"(\d+)\s+{NUMBER}\s+(.+)")
            add(result["nodes"], priority[1], _node(lines, priority), priority[0])
        if not result["nodes"]:
            raise ValueError("Missing BP nodes")
        return result
