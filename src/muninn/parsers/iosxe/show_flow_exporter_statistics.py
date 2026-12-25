"""Parse IOS-XE show flow exporter statistics output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._command_output import command_body
from ._fields import CELL, counter_value, is_placeholder, named_blocks, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_exporter_statistics import (
        ShowFlowExporterStatisticsResultWithNulls,
    )

ExporterName = Annotated[str, SchemaDoc("Flow exporter name.")]
Outcome = Annotated[str, SchemaDoc("Packet send outcome or failure reason.")]
ClientName = Annotated[str, SchemaDoc("Exporter client name including its type.")]


class PacketCounts(TypedDict):
    """Packets and bytes for one send outcome."""

    packets: NotRequired[int]
    bytes: NotRequired[int]


class ClientCounts(TypedDict):
    """Delivery statistics for records or bytes."""

    added: NotRequired[int]
    sent: NotRequired[int]
    failed_to_send: NotRequired[int]


class Client(TypedDict):
    """Counts reported for one client."""

    records: NotRequired[ClientCounts]
    bytes: NotRequired[ClientCounts]


class Exporter(TypedDict):
    """Packet and client statistics for one exporter."""

    last_cleared: NotRequired[str]
    packet_send_statistics: NotRequired[dict[Outcome, PacketCounts]]
    clients: NotRequired[dict[ClientName, Client]]


class ShowFlowExporterStatisticsResult(TypedDict):
    """Send statistics by exporter name."""

    exporters: dict[ExporterName, Exporter]


def _client(lines: list[str]) -> Client:
    rows: dict[str, list[str]] = {}
    group = None
    for line in lines:
        if match := re.fullmatch(r"(Records|Bytes) added:\s*(.*)", line):
            group = match[1].lower()
            if group in rows:
                raise ValueError(f"Duplicate client counter: {line}")
            rows[group] = [f"added: {match[2]}"]
        elif group:
            rows[group].append(line)
        else:
            raise ValueError(f"Missing client counter: {line}")
    labels = {"added": "added", "- sent": "sent", "- failed to send": "failed_to_send"}
    return cast(
        Client,
        {
            key: read_fields(values, labels, set(labels.values()), strict=True)
            for key, values in rows.items()
        },
    )


def _exporter(lines: list[str]) -> Exporter:
    entry = Exporter()
    for index, line in enumerate(lines):
        if line == "Client send statistics:":
            clients = named_blocks(lines[index + 1 :], re.compile(r"Client:\s+(.+)"))
            entry["clients"] = {name: _client(rows) for name, rows in clients.items()}
            break
        if match := re.fullmatch(
            r"Packet send statistics \(last cleared (.+)\):", line
        ):
            if "packet_send_statistics" in entry:
                raise ValueError(f"Duplicate packet heading: {line}")
            if not is_placeholder(match[1]):
                entry["last_cleared"] = match[1]
            entry["packet_send_statistics"] = {}
        elif "packet_send_statistics" in entry:
            _packet(line, entry["packet_send_statistics"])
        else:
            raise ValueError(f"Unexpected exporter row: {line}")
    if not entry:
        raise ValueError("Empty exporter statistics")
    return entry


def _packet(line: str, outcomes: dict[str, PacketCounts]) -> None:
    match = re.fullmatch(rf"([^:]+):\s+({CELL})\s+\(({CELL}) bytes\)", line)
    if not match or match[1] in outcomes:
        raise ValueError(f"Invalid or duplicate packet statistics: {line}")
    counts = PacketCounts()
    if (packets := counter_value(match[2], line)) is not None:
        counts["packets"] = packets
    if (size := counter_value(match[3], line)) is not None:
        counts["bytes"] = size
    outcomes[match[1]] = counts


@register(
    OS.CISCO_IOSXE,
    r"show flow exporter (?P<name>\S+) statistics",
    doc_template="show flow exporter <name> statistics",
)
@register(OS.CISCO_IOSXE, "show flow exporter statistics")
class ShowFlowExporterStatisticsParser(
    BaseParser[
        ShowFlowExporterStatisticsResult, "ShowFlowExporterStatisticsResultWithNulls"
    ]
):
    """Parse show flow exporter statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFlowExporterStatisticsResult:
        """Extract the reported values."""
        output = command_body(output, r"(?:show )?flow exporter(?: \S+)? statistics")
        lines = output.strip().splitlines()
        blocks = named_blocks(lines, re.compile(r"Flow Exporter (.+):"))
        return {"exporters": {name: _exporter(rows) for name, rows in blocks.items()}}
