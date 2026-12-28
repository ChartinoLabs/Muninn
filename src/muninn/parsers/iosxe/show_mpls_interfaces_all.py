"""Read the IOS and IOS-XE MPLS interface table with per-VRF sections."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder, report_cells
from muninn.parsers.iosxe._mpls import PLACEHOLDER, MplsLines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_interfaces_all import (
        ShowMplsInterfacesAllResultWithNulls,
    )


class MplsInterface(TypedDict, total=False):
    """MPLS settings and operational state in the short table."""

    ip_enabled: bool
    ip_protocol: str
    tunnel: bool
    operational: bool


class ShowMplsInterfacesAllResult(TypedDict):
    """Unscoped interfaces and any additional tables headed by a VRF name."""

    interfaces: dict[InterfaceName, MplsInterface]
    vrfs: NotRequired[dict[VrfName, dict[InterfaceName, MplsInterface]]]


_FLAG = rf"(Yes|No|{PLACEHOLDER})"
_ROW = rf"({INTERFACE_NAME})\s+{_FLAG}(?:\s+\((\S+)\))?\s+{_FLAG}\s+{_FLAG}"


def _entry(row: re.Match[str]) -> MplsInterface:
    flags = {"ip_enabled": row[2], "tunnel": row[4], "operational": row[5]}
    entry = cast(
        MplsInterface,
        {
            key: value == "Yes"
            for key, value in flags.items()
            if not is_placeholder(value)
        },
    )
    if row[3] and not is_placeholder(row[3]):
        entry["ip_protocol"] = row[3]
    return entry


def _row(lines: MplsLines, starts: list[int]) -> re.Match[str]:
    line = lines.take(".+")[0]
    end = starts[1]
    if re.fullmatch(INTERFACE_NAME, line) and lines.raw[:1].isspace():
        # Keep any blank flag columns on the continuation line.
        padding = len(lines.raw) - len(lines.line)
        line = (line + " ").ljust(end) + " " * (padding - end) + lines.take(".+")[0]
    elif (name := re.match(INTERFACE_NAME, line)) and name.end() == end:
        # A full interface column can abut the IP flag.
        line = line[:end] + " " + line[end:]
    if row := re.fullmatch(_ROW, line):
        return row
    cells = report_cells(line, starts)
    if any(cells[1:]) and (
        row := re.fullmatch(_ROW, " ".join(cell or "-" for cell in cells))
    ):
        return row
    raise ValueError(f"Invalid MPLS interface: {line}")


@register(OS.CISCO_IOS, "show mpls interfaces all")
@register(OS.CISCO_IOSXE, "show mpls interfaces all")
class ShowMplsInterfacesAllParser(
    BaseParser[ShowMplsInterfacesAllResult, "ShowMplsInterfacesAllResultWithNulls"]
):
    """Parse the table without requiring the BGP and Static columns."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsInterfacesAllResult:
        """Keep an interface in the scope of the last printed VRF."""
        lines = MplsLines(output)
        heading = lines.take(r"Interface\s+IP\s+Tunnel\s+Operational")
        starts = [word.start() for word in re.finditer(r"\S+", heading[0])]
        result = ShowMplsInterfacesAllResult(interfaces={})
        interfaces = result["interfaces"]
        while lines.line:
            if vrf := lines.accept(r"VRF (\S+):"):
                interfaces = {}
                add(result.setdefault("vrfs", {}), vrf[1], interfaces, vrf[0])
            row = _row(lines, starts)
            name = canonical_interface_name(row[1], os=cls.os)
            add(interfaces, name, _entry(row), row[0])
        if not interfaces:
            raise ValueError("Missing MPLS interface rows")
        return result
