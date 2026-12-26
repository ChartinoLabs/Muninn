"""Parse show wireless fabric summary on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.parsers.iosxe._wireless import WORDS, aligned_row, fields, heading
from muninn.parsers.iosxe._wireless_fabric import NetworkName, VnidMapping, mappings
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_fabric_summary import (
        ShowWirelessFabricSummaryResultWithNulls,
    )


ControlPlane = Annotated[str, SchemaDoc("Control plane name.")]
ControlAddress = Annotated[str, SchemaDoc("Control plane IP address.")]


class ControlNode(TypedDict):
    """Control plane node key and status."""

    key: NotRequired[str]
    status: NotRequired[str]


class ShowWirelessFabricSummaryResult(TypedDict):
    """Fabric status, control nodes, and VNID mappings."""

    fabric_status: NotRequired[str]
    control_plane: NotRequired[dict[ControlPlane, dict[ControlAddress, ControlNode]]]
    fabric_vnid_mapping: NotRequired[dict[NetworkName, VnidMapping]]


_NODE = rf"(\S+)\s+({IP_ADDRESS})\s+(?P<key>{CELL})\s+(?P<status>.+)"


@register(OS.CISCO_IOSXE, "show wireless fabric summary")
class ShowWirelessFabricSummaryParser(
    BaseParser[
        ShowWirelessFabricSummaryResult, "ShowWirelessFabricSummaryResultWithNulls"
    ]
):
    """Parse show wireless fabric summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessFabricSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        status = lines.expect(r"Fabric Status\s*:\s*(.+)")[1]
        result = ShowWirelessFabricSummaryResult()
        if not is_unset(status):
            result["fabric_status"] = status
        if lines.take("Control-plane:"):
            columns = lines.next_line
            heading(lines, "Name IP-address Key Status")
            result["control_plane"] = {}
            while lines.next_line and lines.next_line != "Fabric VNID Mapping:":
                row = aligned_row(
                    _NODE,
                    lines.rows.popleft(),
                    columns,
                    "IP-address",
                    "Key",
                    "Status",
                    token_pattern=WORDS,
                )
                nodes = result["control_plane"].setdefault(row[1], {})
                add(nodes, row[2], cast(ControlNode, fields(row)), row[0])
            if not result["control_plane"]:
                raise ValueError("Missing control plane nodes")
        if lines.next_line:
            result["fabric_vnid_mapping"] = mappings(lines)
        return result
