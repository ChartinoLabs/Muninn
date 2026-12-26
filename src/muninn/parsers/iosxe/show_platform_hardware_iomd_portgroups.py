"""Parse IOS-XE IOMD port groups."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    cli_lines,
    is_placeholder,
)
from muninn.parsers.iosxe._switching_ports import port_lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_iomd_portgroups import (
        ShowPlatformHardwareIomdPortgroupsResultWithNulls,
    )

PortGroup = Annotated[str, SchemaDoc("Port group number.")]


class InterfaceEntry(TypedDict):
    """Interface state and bandwidth."""

    status: NotRequired[str]
    bandwidth: NotRequired[str]


class PortGroupEntry(TypedDict):
    """Member ports and the group bandwidth limit."""

    interfaces: dict[InterfaceName, InterfaceEntry]
    max_bandwidth: NotRequired[str]


class ShowPlatformHardwareIomdPortgroupsResult(TypedDict):
    """IOMD port group table."""

    port_groups: dict[PortGroup, PortGroupEntry]


_ROW = re.compile(rf"(\d+)\s+({INTERFACE_NAME})\s+({CELL})\s+({CELL})(?:\s+({CELL}))?")


def _port_row(line: str, starts: list[int]) -> re.Match[str] | None:
    port = re.match(rf"\s*\d+\s+{INTERFACE_NAME}\s+", line)
    row = _ROW.fullmatch(line.strip())
    if port and port.end() >= starts[0] and (not row or not row[5]):
        _, *values = cells(line, [0, *starts])
        return _ROW.fullmatch(port[0].lstrip() + " ".join(v or "-" for v in values))
    return row


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware iomd (?P<slot>\d+(?:/\d+)?) portgroups",
    doc_template="show platform hardware iomd <slot> portgroups",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware iomd switch (?P<switch>\d+)"
    r" (?P<slot>\d+(?:/\d+)?) portgroups",
    doc_template="show platform hardware iomd switch <switch> <slot> portgroups",
)
class ShowPlatformHardwareIomdPortgroupsParser(
    BaseParser[
        ShowPlatformHardwareIomdPortgroupsResult,
        "ShowPlatformHardwareIomdPortgroupsResultWithNulls",
    ]
):
    """Parse IOMD port groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareIomdPortgroupsResult:
        """Read IOMD port groups."""
        lines = cli_lines(output, aligned=True)
        if (
            len(lines) < 2
            or lines[0].split() != "Port Interface Status Interface Group Max".split()
            or lines[1].split() != "Group Bandwith Bandwidth".split()
        ):
            raise ValueError(f"Expected port group columns: {lines[:2]}")
        groups: dict[str, PortGroupEntry] = {}
        # The group limit can be the only bandwidth on a down port.
        status = lines[0].index("Status")
        starts = [status, lines[1].index("Bandwith"), lines[0].index("Group Max")]
        for line in port_lines(lines[2:], lines[0].index("Interface"), status):
            if not (row := _port_row(line, starts)):
                raise ValueError(f"Invalid port group: {line}")
            group = groups.setdefault(row[1], PortGroupEntry(interfaces={}))
            name = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
            entry = InterfaceEntry()
            if not is_placeholder(row[3]):
                entry["status"] = row[3]
            if not is_placeholder(row[4]):
                entry["bandwidth"] = row[4]
            add(group["interfaces"], name, entry, line)
            if row[5] and not is_placeholder(row[5]):
                if "max_bandwidth" in group:
                    raise ValueError(f"Duplicate group bandwidth: {line}")
                group["max_bandwidth"] = row[5]
        if not groups:
            raise ValueError("Missing port groups")
        return {"port_groups": groups}
