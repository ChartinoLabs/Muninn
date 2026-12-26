"""Parse NX-OS 'show interface counters table' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._cli import insert
from ._fields import interface_name, table_lines
from ._multicast import aligned
from ._routing import MISSING, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_interface_counters_table import (
        ShowInterfaceCountersTableResultWithNulls,
    )


class Rates(TypedDict, total=False):
    """Interface description, interval, and traffic rates."""

    description: str
    interval: str
    rx_mbps: float
    rx_percent: float
    tx_mbps: float
    tx_percent: float


class ShowInterfaceCountersTableResult(TypedDict):
    """Traffic rates by interface."""

    interfaces: dict[InterfaceName, Rates]


_HEADER = "Port Description Intvl Rx Mbps Rx %% Tx Mbps Tx %%"
_RATE = r"\d+(?:\.\d+)?"
_PAIR = rf"({_RATE}|{MISSING}) ({_RATE}%|{MISSING})"
_ROW = re.compile(rf"({INTERFACE_NAME}) (?:(.+?) )?(\d+/\d+|{MISSING}) {_PAIR} {_PAIR}")


def _row(line: str) -> re.Match[str]:
    # The description can fill its column and meet the interval without a gap.
    if row := _ROW.fullmatch(" ".join(line.split())):
        return row
    port = line.split()[0]
    if len(line) >= 39 and line[:26].strip() == port:
        description = line[26:39].strip()
        data = aligned(line[39:], (0, 7, 17, 24, 34), r"(?i:not set)|\S+")
        if row := _ROW.fullmatch(" ".join(f"{port} {description} {data}".split())):
            return row
    raise ValueError(f"Invalid rate row: {line}")


def _rates(row: re.Match[str]) -> Rates:
    rates = Rates()
    if present(row[3]):
        rates["interval"] = row[3]
    if present(row[2]):
        rates["description"] = row[2]
    for name, value in zip(
        ("rx_mbps", "rx_percent", "tx_mbps", "tx_percent"),
        row.groups()[3:],
        strict=True,
    ):
        if not present(value):
            continue
        cast(dict[str, float], rates)[name] = float(value.rstrip("%"))
    return rates


@register(OS.CISCO_NXOS, "show interface counters table")
class ShowInterfaceCountersTableParser(
    BaseParser[
        ShowInterfaceCountersTableResult, "ShowInterfaceCountersTableResultWithNulls"
    ]
):
    """Parse show interface counters table on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceCountersTableResult:
        """Read the CLI output."""
        interfaces: dict[str, Rates] = {}
        for line in table_lines(output, "show interface counters table"):
            if " ".join(line.split()) in {
                _HEADER,
                "Collecting and processing interface statistics ...",
            } or SEPARATOR_DASH_RE.fullmatch(line):
                continue
            row = _row(line)
            insert(interfaces, interface_name(row[1], line), _rates(row), line)
        if not interfaces:
            raise ValueError("No interface rates")
        return {"interfaces": interfaces}
