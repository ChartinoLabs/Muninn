"""Parse IOS-XE IPv4 and IPv6 forwarding table summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, is_placeholder, sparse_row
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_ip_active_cef_summary import (
        ShowPlatformSoftwareIpActiveCefSummaryResultWithNulls,
    )

TableId = Annotated[str, SchemaDoc("Forwarding table ID.")]


class ForwardingTable(TypedDict):
    """Forwarding table size and hardware state."""

    vrf_id: NotRequired[int]
    prefixes: NotRequired[int]
    hw: NotRequired[str]
    state: NotRequired[str]


class ShowPlatformSoftwareIpActiveCefSummaryResult(TypedDict):
    """Forwarding tables by VRF name, protocol, and table ID."""

    vrfs: dict[VrfName, dict[AddressFamily, dict[TableId, ForwardingTable]]]


_ROW = (
    rf"(\S+)\s+{NUMBER}\s+(\d+)\s+(\S+)(?:\s+{NUMBER})?"
    rf"(?:\s+(?:hw:\s+({CELL})\s+\((.+)\)|{PLACEHOLDER}))?"
)


def _table_row(lines: Lines, header: str) -> re.Match[str]:
    line = lines.rows.popleft()
    width = header.index("VRF id")
    if len(line) >= width and " " not in line and lines.rows:
        line += " " + lines.rows.popleft()
    row = re.fullmatch(_ROW, line)
    if not row and " " not in line[:width] and len(line) > width:
        # A full name column can abut the numeric VRF ID.
        row = re.fullmatch(_ROW, line[:width] + " " + line[width:])
    if not row or row.start(4) == header.index("Prefixes"):
        # A prefix count cannot stand in for a blank protocol key.
        gaps = tuple(
            header.index(label) - 1
            for label in ("VRF id", "Table id", "Protocol", "Prefixes", "State")
        )
        row = re.fullmatch(_ROW, sparse_row(line, gaps))
    if not row or is_placeholder(row[1]) or is_placeholder(row[4]):
        raise ValueError(f"Invalid forwarding table: {line}")
    return row


@register(OS.CISCO_IOSXE, "show platform software ip FP active cef summary")
@register(
    OS.CISCO_IOSXE,
    r"show platform software ip (?P<slot>\S+) active cef summary",
    doc_template="show platform software ip <slot> active cef summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software ipv6 (?P<slot>\S+) active cef summary",
    doc_template="show platform software ipv6 <slot> active cef summary",
)
class ShowPlatformSoftwareIpActiveCefSummaryParser(
    BaseParser[
        ShowPlatformSoftwareIpActiveCefSummaryResult,
        "ShowPlatformSoftwareIpActiveCefSummaryResultWithNulls",
    ]
):
    """Parse IPv4 and IPv6 forwarding table summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareIpActiveCefSummaryResult:
        """Group tables by the printed VRF and protocol."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("Forwarding Table Summary")
        header = lines.expect(
            r"Name\s+VRF id\s+Table id\s+Protocol\s+Prefixes\s+State"
        )[0]
        lines.expect("-+")
        result = ShowPlatformSoftwareIpActiveCefSummaryResult(vrfs={})
        while lines.rows:
            row = _table_row(lines, header)
            tables = result["vrfs"].setdefault(row[1], {}).setdefault(row[4], {})
            entry = ForwardingTable()
            if row[2]:
                entry["vrf_id"] = int(row[2])
            if row[5]:
                entry["prefixes"] = int(row[5])
            if row[6] and not is_placeholder(row[6]):
                entry["hw"] = row[6]
            if row[7] and not is_placeholder(row[7]):
                entry["state"] = row[7]
            add(tables, row[3], entry, row[0])
        if not result["vrfs"]:
            raise ValueError("Missing forwarding tables")
        return result
