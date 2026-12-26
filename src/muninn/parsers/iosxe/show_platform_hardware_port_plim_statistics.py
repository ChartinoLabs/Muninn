"""Parse IOS-XE per-port PLIM statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    cli_lines,
    counter_value,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_port_plim_statistics import (
        ShowPlatformHardwarePortPlimStatisticsResultWithNulls,
    )

PortNumber = Annotated[str, SchemaDoc("PLIM interface path.")]
Priority = Annotated[str, SchemaDoc("PLIM priority name.")]


class Traffic(TypedDict):
    """Packet and byte counters for one direction and priority."""

    packets: NotRequired[int]
    bytes: NotRequired[int]
    drop_packets: NotRequired[int]
    drop_bytes: NotRequired[int]
    err_packets: NotRequired[int]
    err_bytes: NotRequired[int]


class InterfaceEntry(TypedDict):
    """PLIM receive and transmit priority groups."""

    rx: NotRequired[dict[Priority, Traffic]]
    tx: NotRequired[dict[Priority, Traffic]]


class ShowPlatformHardwarePortPlimStatisticsResult(TypedDict):
    """PLIM priority statistics by port."""

    interfaces: dict[PortNumber, InterfaceEntry]


def _traffic(direction: str, rows: list[str]) -> Traffic:
    counters: dict[str, int] = {}
    pattern = rf"{direction}\s+(?:(Drop|Err)\s+)?Pkts\s+({NUMBER})\s+Bytes\s+({NUMBER})"
    for line in rows:
        if not (row := re.fullmatch(pattern, line)):
            raise ValueError(f"Invalid PLIM traffic: {line}")
        prefix = row[1].lower() + "_" if row[1] else ""
        if (packets := counter_value(row[2], line)) is not None:
            add(counters, prefix + "packets", packets, line)
        if (size := counter_value(row[3], line)) is not None:
            add(counters, prefix + "bytes", size, line)
    if not rows:
        raise ValueError(f"Missing {direction} traffic")
    return cast(Traffic, counters)


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware port (?P<port>\d+(?:/\d+)*) plim statistics",
    doc_template="show platform hardware port <port> plim statistics",
)
class ShowPlatformHardwarePortPlimStatisticsParser(
    BaseParser[
        ShowPlatformHardwarePortPlimStatisticsResult,
        "ShowPlatformHardwarePortPlimStatisticsResultWithNulls",
    ]
):
    """Parse per-port PLIM statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwarePortPlimStatisticsResult:
        """Read per-port PLIM statistics."""
        interfaces: dict[str, InterfaceEntry] = {}
        for header, rows in blocks(cli_lines(output), r"Interface (\d+/\d+/\d+)"):
            interface = InterfaceEntry()
            for group, lines in blocks(rows, r"(RX|TX) (\S+) Priority"):
                priorities = (
                    interface.setdefault("rx", {})
                    if group[1] == "RX"
                    else interface.setdefault("tx", {})
                )
                add(priorities, group[2], _traffic(group[1], lines), group[0])
            if not interface:
                raise ValueError(f"Missing priorities: {header[0]}")
            add(interfaces, header[1], interface, header[0])
        if not interfaces:
            raise ValueError("Missing PLIM interface")
        return {"interfaces": interfaces}
