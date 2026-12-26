"""Parse Cisco ASA ``show traffic``."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.cisco_asa._traffic_rates import RateWindows, add_rate
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import named_blocks
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_traffic import ShowTrafficResultWithNulls


class Traffic(TypedDict, total=False):
    """Totals and rates since the start of the interval."""

    seconds: float
    packets: int
    bytes: int
    packets_per_second: int
    bytes_per_second: int


class InterfaceTraffic(TypedDict, total=False):
    """Traffic in both directions and recent rate windows."""

    received: Traffic
    transmitted: Traffic
    rates: RateWindows


class ShowTrafficResult(TypedDict):
    """Interface traffic by physical interface."""

    interfaces: dict[InterfaceName, InterfaceTraffic]


def _traffic(rows: list[str]) -> InterfaceTraffic:
    entry = InterfaceTraffic()
    direction: dict | None = None
    for line in rows:
        if m := re.fullmatch(
            r"(received|transmitted) \(in (\d+(?:\.\d+)?) secs\):", line
        ):
            if m[1] in entry:
                raise ValueError(f"Repeated traffic block: {line}")
            direction = cast(dict, entry)[m[1]] = {"seconds": float(m[2])}
        elif " minute " in line:
            direction = None
            add_rate(entry.setdefault("rates", {}), line)
        elif direction is not None:
            _totals(direction, line)
        else:
            raise ValueError(f"Unexpected traffic row: {line}")
    if not entry:
        raise ValueError("Missing traffic data")
    return entry


def _totals(direction: dict, line: str) -> None:
    if m := re.fullmatch(rf"({NUMBER}) packets\s+({NUMBER}) bytes", line):
        keys = ("packets", "bytes")
    elif m := re.fullmatch(rf"({NUMBER}) pkts/sec\s+({NUMBER}) bytes/sec", line):
        keys = ("packets_per_second", "bytes_per_second")
    else:
        raise ValueError(f"Invalid traffic row: {line}")
    if direction.keys() & set(keys):
        raise ValueError(f"Repeated traffic row: {line}")
    direction.update(counters(keys, m[1], m[2]))


@register(OS.CISCO_ASA, "show traffic")
class ShowTrafficParser(BaseParser[ShowTrafficResult, "ShowTrafficResultWithNulls"]):
    """Parser for Cisco ASA ``show traffic``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowTrafficResult:
        """Parse ``show traffic`` CLI output."""
        interfaces: dict[str, InterfaceTraffic] = {}
        for name, rows in named_blocks(
            cli_lines(output), re.compile(r"(\S+):")
        ).items():
            key = canonical_interface_name(name, os=cls.os)
            if key in interfaces:
                raise ValueError(f"Repeated interface: {name}")
            interfaces[key] = _traffic(rows)
        return {"interfaces": interfaces}
