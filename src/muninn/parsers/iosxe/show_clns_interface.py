"""Parse 'show clns interface' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import (
    Level,
    check_key,
    interface,
    lines,
    read_fields,
    sections,
)
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_clns_interface import ShowClnsInterfaceResultWithNulls


class CircuitLevel(TypedDict, total=False):
    """Level-specific LAN parameters."""

    metric: int
    priority: int
    circuit_id: str
    dr_id: str
    ipv6_metric: int
    active_adjacencies: int
    next_lan_hello_ms: int
    next_lan_hello_seconds: int


class Circuit(TypedDict):
    """Routing protocol and circuit information for one process."""

    routing_protocol: str
    circuit_type: NotRequired[str]
    interface_number: NotRequired[str]
    local_circuit_id: NotRequired[str]
    neighbor_extended_local_circuit_id: NotRequired[str]
    levels: NotRequired[dict[Level, CircuitLevel]]
    next_hello_seconds: NotRequired[int]
    if_state: NotRequired[str]


class ClnsInterface(TypedDict):
    """CLNS state and settings on an interface."""

    status: str
    line_protocol: str
    protocol_processing: NotRequired[str]
    checksums: NotRequired[str]
    mtu: NotRequired[int]
    encapsulation: NotRequired[str]
    erpdus: NotRequired[str]
    min_interval_ms: NotRequired[int]
    fast_switching: NotRequired[str]
    sse_switching: NotRequired[str]
    dec_compatibility_mode: NotRequired[str]
    next_esh_ish_seconds: NotRequired[int]
    tags: NotRequired[dict[IsisInstance, Circuit]]


class ShowClnsInterfaceResult(TypedDict):
    """CLNS interfaces by canonical name."""

    interfaces: dict[InterfaceName, ClnsInterface]


_HEADER = re.compile(r"(\S+) is (.+), line protocol is (.+)")
_SETTINGS = (
    (r"CLNS protocol processing (.+)", "protocol_processing"),
    (r"Checksums (\S+), MTU (\d+), Encapsulation (.+)", "checksums mtu encapsulation"),
    (r"ERPDUs (\S+), min\. interval (\d+) msec\.", "erpdus min_interval_ms"),
    (r"CLNS fast switching (.+)", "fast_switching"),
    (r"CLNS SSE switching (.+)", "sse_switching"),
    (r"DEC compatibility mode (.+) for this interface", "dec_compatibility_mode"),
    (r"Next ESH/ISH in (\d+) seconds", "next_esh_ish_seconds"),
)
_CIRCUIT = (
    (r"Circuit Type: (.+)", "circuit_type"),
    (
        r"Interface number (\S+), local circuit ID (\S+)",
        "interface_number local_circuit_id",
    ),
    (
        r"Neighbor Extended Local Circuit ID: (\S+)",
        "neighbor_extended_local_circuit_id",
    ),
    (r"Next IS-IS Hello in (\d+) seconds", "next_hello_seconds"),
    (r"if state (.+)", "if_state"),
)
_LEVEL = (
    (
        r"Metric: (\d+), Priority: (\d+), Circuit ID: (\S+)",
        "metric priority circuit_id",
    ),
    (r"DR ID: (\S+)", "dr_id"),
    (r"IPv6 Metric: (\d+)", "ipv6_metric"),
    (r"Number of active adjacencies: (\d+)", "active_adjacencies"),
    (r"Next IS-IS LAN Hello in (\d+) milliseconds", "next_lan_hello_ms"),
    (r"Next IS-IS LAN Hello in (\d+) seconds", "next_lan_hello_seconds"),
)


def _details(entry: ClnsInterface, rows: list[str]) -> None:
    circuit = None
    level = None
    for row in rows:
        if match := re.fullmatch(r"Routing Protocol: (\S+) \((\S+)\)", row):
            tags = entry.setdefault("tags", {})
            check_key(tags, match[2], row)
            circuit = Circuit(routing_protocol=match[1])
            tags[match[2]] = circuit
            level = None
        elif circuit is None:
            if not read_fields(entry, row, _SETTINGS):
                raise ValueError(f"Invalid interface setting: {row}")
        elif not read_fields(
            circuit,
            row,
            _CIRCUIT,
            strings=(
                "interface_number",
                "local_circuit_id",
                "neighbor_extended_local_circuit_id",
            ),
        ):
            detail = row
            if match := re.search(r"([Ll]evel-\d+) ", row):
                level = circuit.setdefault("levels", {}).setdefault(
                    match[1].capitalize(), {}
                )
                detail = row.replace(match[0], "", 1)
            if level is None or not read_fields(
                level, detail, _LEVEL, strings=("circuit_id", "dr_id")
            ):
                raise ValueError(f"Invalid circuit setting: {row}")


@register(OS.CISCO_IOSXE, "show clns interface")
class ShowClnsInterfaceParser(
    BaseParser[ShowClnsInterfaceResult, "ShowClnsInterfaceResultWithNulls"]
):
    """Parser for 'show clns interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowClnsInterfaceResult:
        """Parse show clns interface output."""
        interfaces: dict[str, ClnsInterface] = {}
        for header, rows in sections(lines(output), _HEADER):
            name = interface(header[1])
            check_key(interfaces, name, header[0])
            entry = ClnsInterface(status=header[2], line_protocol=header[3])
            _details(entry, rows)
            interfaces[name] = entry
        return {"interfaces": interfaces}
