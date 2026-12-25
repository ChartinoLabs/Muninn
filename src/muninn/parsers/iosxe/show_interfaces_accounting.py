"""Parse IOS-XE 'show interfaces accounting' output."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._switching import data_lines, interface_key, reported
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_accounting import (
        ShowInterfacesAccountingResultWithNulls,
    )


ProtocolName = Annotated[str, SchemaDoc("Accounting protocol name.")]

_INTERFACE = re.compile(rf"({INTERFACE_NAME})(?:\s+(.+))?")
_LEGEND = ("INPKTS ", "RXBYTES:", "Pkts In:", "Chars In:", "RXBS:", "TXBS:")
_HEADER = "Protocol Pkts In Chars In Pkts Out Chars Out"
_COUNTERS = ("pkts_in", "chars_in", "pkts_out", "chars_out")
_RATES = ("rx_bps", "rx_pps", "tx_bps", "tx_pps")
_NO_TRAFFIC = "No traffic sent or received on this interface."


class ProtocolCounters(TypedDict, total=False):
    """Traffic counters and optional bit and packet rates per second."""

    pkts_in: int
    chars_in: int
    pkts_out: int
    chars_out: int
    rx_bps: int
    rx_pps: int
    tx_bps: int
    tx_pps: int


class InterfaceAccounting(TypedDict):
    """Counters for an interface, empty when the CLI reports no traffic."""

    description: NotRequired[str]
    protocols: dict[ProtocolName, ProtocolCounters]


class ShowInterfacesAccountingResult(TypedDict):
    """Parsed 'show interfaces accounting' output."""

    interfaces: dict[InterfaceName, InterfaceAccounting]


def _add_row(
    line: str,
    fields: tuple[str, ...],
    ends: list[int],
    protocols: dict[str, ProtocolCounters],
) -> None:
    # Protocol and counter headings are right-aligned. Preserve spaces in
    # protocol names and use the header widths for missing counters.
    width = ends[0]
    if len(line) > width and line[width].isspace() and not line[width - 1].isspace():
        protocol = line[:width].strip()
        values = line[width:].split()
        if len(values) < len(fields):
            values = [line[a:b].strip() for a, b in pairwise(ends)]
            if line[ends[-1] :].strip():
                raise ValueError(f"Invalid accounting row: {line}")
    else:
        protocol, *values = line.strip().rsplit(None, len(fields))
    if not protocol or protocol in protocols or len(values) != len(fields):
        raise ValueError(f"Invalid or repeated accounting row: {line}")
    counters: dict[str, int] = {}
    for field, value in zip(fields, values, strict=True):
        if not reported(value):
            continue
        if not value.isdecimal():
            raise ValueError(f"Invalid accounting counter: {line}")
        counters[field] = int(value)
    protocols[protocol] = cast(ProtocolCounters, counters)


def _read_protocols(
    lines: list[str], i: int, protocols: dict[str, ProtocolCounters]
) -> int:
    while i < len(lines) and lines[i].lstrip().startswith(_LEGEND):
        i += 1
    header = " ".join(lines[i].split()) if i < len(lines) else ""
    if header == _HEADER:
        fields = _COUNTERS
    elif header == _HEADER + " RXBS RXPS TXBS TXPS":
        fields = _COUNTERS + _RATES
    else:
        raise ValueError(f"Missing protocol heading near {lines[i - 1 : i + 1]}")
    ends = [m.end() for m in re.finditer(r"Protocol|In|Out|[RT]X[BP]S", lines[i])]
    i += 1
    if i < len(lines) and SEPARATOR_DASH_SPACE_RE.fullmatch(lines[i].strip()):
        i += 1
    if i < len(lines) and lines[i].strip() == _NO_TRAFFIC:
        return i + 1
    while i < len(lines):
        # IPv6 resembles an interface name. A new block has a heading or legend.
        if i + 1 < len(lines) and lines[i + 1].lstrip().startswith(
            ("Protocol ", *_LEGEND)
        ):
            break
        _add_row(lines[i], fields, ends, protocols)
        i += 1
    if not protocols:
        raise ValueError(f"Missing accounting rows near {lines[i - 1 : i + 1]}")
    return i


@register(
    OS.CISCO_IOSXE,
    rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) accounting",
    doc_template="show interfaces <interface> accounting",
)
@register(OS.CISCO_IOSXE, "show interfaces accounting")
class ShowInterfacesAccountingParser(
    BaseParser[
        ShowInterfacesAccountingResult, "ShowInterfacesAccountingResultWithNulls"
    ]
):
    """Parse 'show interfaces accounting' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesAccountingResult:
        """Read four or eight columns according to each protocol heading."""
        interfaces: dict[str, InterfaceAccounting] = {}
        lines = data_lines(output, aligned=True)
        i = 0
        while i < len(lines):
            match = _INTERFACE.fullmatch(lines[i].strip())
            if not match:
                raise ValueError(f"Expected accounting interface: {lines[i]}")
            name = interface_key(match, interfaces)
            entry = InterfaceAccounting(protocols={})
            if match[2] and reported(match[2]):
                entry["description"] = match[2]
            interfaces[name] = entry
            i = _read_protocols(lines, i + 1, entry["protocols"])
        if not interfaces:
            raise ValueError("No interface accounting found")
        return {"interfaces": interfaces}
