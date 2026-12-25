"""Parse IOS-XE 'show udld <interface>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe.show_udld import UdldPort
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_udld_interface import ShowUdldInterfaceResultWithNulls


EntryNumber = Annotated[str, SchemaDoc("UDLD neighbor cache entry number.")]
EchoNumber = Annotated[str, SchemaDoc("Neighbor echo number.")]


class UdldEcho(TypedDict, total=False):
    """Identifiers echoed by the neighbor."""

    device: str
    port: str


class UdldNeighbor(TypedDict, total=False):
    """One entry in the port's neighbor cache."""

    expiration_time_ms: int
    cache_device_index: int
    neighbor_state: str
    device_id: str
    port_id: str
    echoes: dict[EchoNumber, UdldEcho]
    tlv_message_interval_seconds: int
    tlv_timeout_interval: int
    tlv_cdp_device_name: str


class InterfacePort(UdldPort, total=False):
    """Port settings, state, and optional neighbor cache."""

    neighbor_fast_hello_config: str
    neighbor_fast_hello_interval_ms: int
    neighbors: dict[EntryNumber, UdldNeighbor]


class ShowUdldInterfaceResult(TypedDict):
    """UDLD ports by local name."""

    interfaces: dict[InterfaceName, InterfacePort]


_PORT = {
    "Port enable administrative configuration setting": "admin_mode",
    "Port enable operational state": "operational_mode",
    "Current bidirectional state": "bidirectional_state",
    "Current operational state": "operational_state",
    "Message interval": "message_interval_ms",
    "Time out interval": "timeout_ms",
    "Port fast-hello configuration setting": "fast_hello_config",
    "Port fast-hello interval": "fast_hello_interval_ms",
    "Port fast-hello operational state": "fast_hello_state",
    "Neighbor fast-hello configuration setting": "neighbor_fast_hello_config",
    "Neighbor fast-hello interval": "neighbor_fast_hello_interval_ms",
}
_NEIGHBOR = {
    "Expiration time": "expiration_time_ms",
    "Cache Device index": "cache_device_index",
    "Current neighbor state": "neighbor_state",
    "Device ID": "device_id",
    "Port ID": "port_id",
    "TLV Message interval": "tlv_message_interval_seconds",
    "TLV Time out interval": "tlv_timeout_interval",
    "TLV CDP Device name": "tlv_cdp_device_name",
}


def _field(
    data: dict[str, object], labels: dict[str, str], line: str, seen: set[str]
) -> None:
    label, _, value = line.partition(":")
    key = labels.get(label)
    value = value.strip()
    if not key or not value or label in seen:
        raise ValueError(f"Unexpected or duplicate UDLD field: {line}")
    seen.add(label)
    if key.endswith("_ms"):
        value = value.removesuffix(" ms")
    elif key.endswith("_seconds"):
        value = value.removesuffix(" sec")
    if is_placeholder(value) or value.lower() == "not set":
        return
    # Unknown is a reported bidirectional state on disabled ports.
    if value.lower() == "unknown" and key != "bidirectional_state":
        return
    if key.endswith(("_ms", "_seconds")) or key in {
        "cache_device_index",
        "tlv_timeout_interval",
    }:
        if not value.isdecimal():
            raise ValueError(f"Invalid UDLD quantity: {line}")
        data[key] = int(value)
    elif key in {"port_id", "port"}:
        data[key] = canonical_interface_name(value, os=OS.CISCO_IOSXE)
    else:
        data[key] = value


def _neighbor(lines: list[str]) -> UdldNeighbor:
    data: dict[str, object] = {}
    seen: set[str] = set()
    echoes: dict[str, UdldEcho] = {}
    for line in lines:
        if match := re.match(r"Neighbor echo (\d+) ", line):
            echo = echoes.setdefault(match[1], {})
            labels = {f"{match[0]}device": "device", f"{match[0]}port": "port"}
            _field(
                cast(dict[str, object], echo),
                labels,
                line,
                seen,
            )
        elif line != "No TLV fast-hello interval":
            _field(data, _NEIGHBOR, line, seen)
    if echoes:
        data["echoes"] = echoes
    if not data:
        raise ValueError("Missing UDLD neighbor data")
    return cast(UdldNeighbor, data)


def _port(lines: list[str]) -> InterfacePort:
    data: dict[str, object] = {}
    seen: set[str] = set()
    neighbors: dict[str, UdldNeighbor] = {}
    while lines and not lines[0].startswith("Entry "):
        _field(data, _PORT, lines.pop(0), seen)
    for header, body in blocks(lines, r"Entry (\d+)"):
        add(neighbors, header[1], _neighbor(body), header[0])
    if neighbors:
        data["neighbors"] = neighbors
    if not data:
        raise ValueError("Missing UDLD port data")
    return cast(InterfacePort, data)


@register(
    OS.CISCO_IOSXE,
    rf"show udld (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show udld <interface>",
)
class ShowUdldInterfaceParser(
    BaseParser[ShowUdldInterfaceResult, "ShowUdldInterfaceResultWithNulls"]
):
    """Parse 'show udld <interface>'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowUdldInterfaceResult:
        """Read local state and neighbor entries per interface."""
        ports: dict[str, InterfacePort] = {}
        lines = [
            line for line in cli_lines(output) if not SEPARATOR_DASH_RE.fullmatch(line)
        ]
        for header, body in blocks(lines, rf"Interface\s+({INTERFACE_NAME})"):
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            add(ports, name, _port(body), header[0])
        if not ports:
            raise ValueError("Missing UDLD interfaces")
        return {"interfaces": ports}
