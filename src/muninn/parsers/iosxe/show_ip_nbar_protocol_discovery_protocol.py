"""Parse IOS-XE show ip nbar protocol-discovery protocol output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._command_output import command_body
from ._fields import CELL, counter_value, is_placeholder, named_blocks

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nbar_protocol_discovery_protocol import (
        ShowIpNbarProtocolDiscoveryProtocolResultWithNulls,
    )

ProtocolName = Annotated[str, SchemaDoc("NBAR protocol classification.")]


class Counters(TypedDict):
    """Traffic counters in one direction."""

    packet_count: NotRequired[int]
    byte_count: NotRequired[int]
    bit_rate_bps: NotRequired[int]
    max_bit_rate_bps: NotRequired[int]


class Traffic(TypedDict):
    """Input and output columns for one protocol or the total."""

    input: NotRequired[Counters]
    output: NotRequired[Counters]


class Interface(TypedDict):
    """Interface discovery statistics and the printed rate interval."""

    last_clearing: NotRequired[str]
    rate_interval: NotRequired[str]
    protocols: NotRequired[dict[ProtocolName, Traffic]]
    total: NotRequired[Traffic]


class ShowIpNbarProtocolDiscoveryProtocolResult(TypedDict):
    """NBAR protocol discovery statistics by interface."""

    interfaces: dict[InterfaceName, Interface]


_CLEARING = re.compile(
    r'Last clearing of "show ip nbar protocol-discovery" counters (.+)'
)
_FIELDS = ("packet_count", "byte_count", "bit_rate_bps", "max_bit_rate_bps")


def _header(lines: list[str], entry: Interface) -> tuple[int, int]:
    offset = 0
    if lines and (match := _CLEARING.fullmatch(lines[0].strip())):
        if not is_placeholder(match[1]):
            entry["last_clearing"] = match[1]
        offset = 1
    header = [" ".join(line.split()) for line in lines[offset : offset + 7]]
    if not header or header[0] != "Input Output":
        # The totals-only layout omits the headings and starts output at column 60.
        return offset, 59
    if (
        len(header) != 7
        or not SEPARATOR_DASH_SPACE_RE.fullmatch(header[1])
        or header[2:4]
        != ["Protocol Packet Count Packet Count", "Byte Count Byte Count"]
        or not SEPARATOR_DASH_SPACE_RE.fullmatch(header[6])
    ):
        raise ValueError(f"Invalid discovery header: {lines[offset : offset + 7]}")
    interval = header[4].split()[0]
    for label, line in zip(("Bit Rate", "Max Bit Rate"), header[4:6], strict=True):
        column = f"{interval} {label} (bps)"
        if line != f"{column} {column}":
            raise ValueError(f"Invalid rate header: {line}")
    entry["rate_interval"] = interval
    return offset + 7, lines[offset].index("Output")


def _row(lines: list[str], index: int, output_column: int) -> tuple[str, Traffic, int]:
    protocol = lines[index].split()[0]
    first = lines[index].replace(protocol, " " * len(protocol), 1)
    start = index if first.strip() else index + 1
    rows = lines[start : start + 4]
    if len(rows) != 4:
        raise ValueError(f"Incomplete protocol counters: {lines[index:]}")
    incoming: dict[str, int] = {}
    outgoing: dict[str, int] = {}
    for key, raw in zip(_FIELDS, rows, strict=True):
        line = first if key == "packet_count" and start == index else raw
        cells = re.findall(CELL, line)
        if len(cells) == 1:
            cells = [line[:output_column].strip(), line[output_column:].strip()]
        if len(cells) != 2:
            raise ValueError(f"Invalid protocol counters: {raw}")
        for target, value in zip((incoming, outgoing), cells, strict=True):
            if (number := counter_value(value, raw)) is not None:
                target[key] = number
    traffic = Traffic()
    if incoming:
        traffic["input"] = cast(Counters, incoming)
    if outgoing:
        traffic["output"] = cast(Counters, outgoing)
    return protocol, traffic, start + 4


def _interface(lines: list[str]) -> Interface:
    entry = Interface()
    index, output_column = _header(lines, entry)
    if index == len(lines):
        raise ValueError(f"Missing discovery counters: {lines}")
    while index < len(lines):
        protocol, traffic, next_index = _row(lines, index, output_column)
        if protocol == "Total":
            if "total" in entry:
                raise ValueError(f"Duplicate total: {lines[index]}")
            entry["total"] = traffic
        else:
            protocols = entry.setdefault("protocols", {})
            if protocol in protocols:
                raise ValueError(f"Duplicate protocol: {lines[index]}")
            protocols[protocol] = traffic
        index = next_index
    return entry


@register(OS.CISCO_IOSXE, "show ip nbar protocol-discovery protocol")
class ShowIpNbarProtocolDiscoveryProtocolParser(
    BaseParser[
        ShowIpNbarProtocolDiscoveryProtocolResult,
        "ShowIpNbarProtocolDiscoveryProtocolResultWithNulls",
    ]
):
    """Parse show ip nbar protocol-discovery protocol."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.QOS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpNbarProtocolDiscoveryProtocolResult:
        """Extract the reported values."""
        output = command_body(
            output, r"sh(?:ow)? ip nbar protocol-discovery(?: protocol)?"
        )
        lines = output.strip().splitlines()
        blocks = named_blocks(
            lines, re.compile(rf"({INTERFACE_NAME})"), keep_spacing=True
        )
        interfaces: dict[str, Interface] = {}
        for name, rows in blocks.items():
            interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            if interface in interfaces:
                raise ValueError(f"Duplicate interface: {name}")
            interfaces[interface] = _interface(rows)
        return {"interfaces": interfaces}
