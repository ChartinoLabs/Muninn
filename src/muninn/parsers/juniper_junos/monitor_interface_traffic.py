"""Parse Junos 'monitor interface traffic' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_tables import (
    aligned_columns,
    counters,
    insert,
    interface_name,
    interface_rows,
    lines_for,
    number,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.monitor_interface_traffic import (
        MonitorInterfaceTrafficResultWithNulls,
    )


class InterfaceTraffic(TypedDict):
    """Packet counts and displayed packet rates."""

    link_status: NotRequired[str]
    input_packets: NotRequired[int]
    input_rate_pps: NotRequired[int]
    output_packets: NotRequired[int]
    output_rate_pps: NotRequired[int]


class MonitorInterfaceTrafficResult(TypedDict):
    """One screen of traffic measurements."""

    hostname: str
    seconds: NotRequired[int]
    time: NotRequired[str]
    interfaces: dict[InterfaceName, InterfaceTraffic]


_ROW = re.compile(
    r"(\S+)\s+(\S+)\s+([^\s()]+)(?:\s+\((\S+)\))?\s+([^\s()]+)(?:\s+\((\S+)\))?"
)
_HEADING = "Interface Link Input packets (pps) Output packets (pps)"
_FOOTER = re.compile(
    r"Bytes=b, Clear=c, Delta=d, Packets=p, Quit=q or ESC, Rate=r, "
    r"Up=\^U, Down=\^D Time: (\S+)"
)


def _traffic_row(line: str, heading: str) -> tuple[str, str, list[str]]:
    if row := _ROW.fullmatch(line.strip()):
        return row[1], row[2], list(row.groups("")[2:])
    # A missing total can leave just its parenthesized rate.
    tokens = list(re.finditer(r"\S+", line))
    if len(tokens) < 3:
        raise ValueError(f"Invalid traffic row: {line}")
    ends = [m.end() for m in re.finditer(r"packets|\(pps\)", heading)]
    values = aligned_columns(line, tokens[1].end(), ends)
    for i in (1, 3):
        if values[i]:
            match = re.fullmatch(r"\((\S+)\)", values[i])
            if not match:
                raise ValueError(f"Invalid rate: {line}")
            values[i] = match[1]
    return tokens[0][0], tokens[1][0], values


@register(OS.JUNIPER_JUNOS, "monitor interface traffic")
class MonitorInterfaceTrafficParser(
    BaseParser[MonitorInterfaceTrafficResult, "MonitorInterfaceTrafficResultWithNulls"]
):
    """Read monitor interface traffic on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> MonitorInterfaceTrafficResult:
        """Read packet totals independently of optional parenthesized rates."""
        lines = lines_for(output, cls.command)
        if len(lines) < 3 or " ".join(lines[1].split()) != _HEADING:
            raise ValueError("Missing interface traffic table")
        header = re.fullmatch(r"(\S+)\s+Seconds:\s+(\S+)", lines[0].strip())
        if not header:
            raise ValueError(f"Invalid monitor header: {lines[0]}")
        result = MonitorInterfaceTrafficResult(hostname=header[1], interfaces={})
        if populated(header[2]):
            result["seconds"] = number(header[2], lines[0])
        if footer := _FOOTER.fullmatch(lines[-1].strip()):
            result["time"] = footer[1]
            lines.pop()
        for line in interface_rows(lines[2:]):
            name, link, values = _traffic_row(line, lines[1])
            entry = cast(
                InterfaceTraffic,
                counters(
                    line,
                    values,
                    (
                        "input_packets",
                        "input_rate_pps",
                        "output_packets",
                        "output_rate_pps",
                    ),
                ),
            )
            if populated(link):
                entry["link_status"] = link
            insert(result["interfaces"], interface_name(name), entry, line)
        if not result["interfaces"]:
            raise ValueError("Missing interface traffic rows")
        return result
