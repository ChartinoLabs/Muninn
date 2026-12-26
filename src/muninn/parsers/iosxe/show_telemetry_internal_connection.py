"""Parse IOS-XE internal telemetry connections and transport profiles."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fields import CELL, add, cli_lines, is_placeholder, sparse_row
from ._switching import table_rows
from .show_telemetry_connection_all import ConnectionIndex

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_internal_connection import (
        ShowTelemetryInternalConnectionResultWithNulls,
    )


VrfId = Annotated[str, SchemaDoc("Source VRF ID.")]
PeerAddress = Annotated[str, SchemaDoc("Telemetry peer address.")]
PeerPort = Annotated[str, SchemaDoc("Telemetry peer port.")]


class Connection(TypedDict):
    """Endpoints and state of an indexed connection."""

    peer_address: str
    port: NotRequired[int]
    source_address: NotRequired[str]
    state: NotRequired[str]


class Transport(TypedDict):
    """Transport and state for an unindexed connection."""

    transport: NotRequired[str]
    state: NotRequired[str]
    profile: NotRequired[str]


class Vrf(TypedDict):
    """Connections keyed by index or by the printed endpoint details."""

    connections: NotRequired[dict[ConnectionIndex, Connection]]
    peers: NotRequired[
        dict[PeerAddress, dict[PeerPort, dict[SourceAddress, Transport]]]
    ]


class ShowTelemetryInternalConnectionResult(TypedDict):
    """Internal telemetry connections grouped by source VRF."""

    vrfs: dict[VrfId, Vrf]


_ENDPOINT = rf"({IPV4_ADDRESS})\s+(\d+)\s+(\S+)\s+({IPV4_ADDRESS})"
_INDEXED = re.compile(
    rf"(\d+)\s+({IPV4_ADDRESS})\s+({NUMBER})\s+(\S+)\s+"
    rf"({IPV4_ADDRESS}|{PLACEHOLDER})(?:\s+({CELL}))?"
)
_TRANSPORT = re.compile(rf"{_ENDPOINT}\s+({CELL})\s+({CELL})(?:\s+({CELL}))?")


def _transport_lines(lines: list[str]) -> list[str]:
    rows: list[str] = []
    for line in lines:
        # A long profile may continue under the final column.
        if (
            rows
            and rows[-1][0].isdigit()
            and re.fullmatch(r"\S{13,}", rows[-1][66:])
            and re.fullmatch(r" {66}\S+", line)
        ):
            rows[-1] += line.strip()
        else:
            rows.append(line)
    return rows


def _aligned(line: str, gaps: tuple[int, ...]) -> str:
    if not line.lstrip()[0].isdigit():
        return line
    # A full-width peer touches the five-digit port. Inserting the missing
    # separator moves every subsequent column, including a blank state.
    if re.fullmatch(IPV4_ADDRESS, line[:15]) and line[15:20].isdigit():
        line = line[:15] + " " + line[15:]
        gaps = tuple(pos + 1 for pos in gaps)
    return sparse_row(line, gaps)


def _indexed(vrfs: dict[str, Vrf], row: re.Match[str]) -> None:
    index, peer, port, vrf, source, state = row.groups()
    if is_placeholder(vrf):
        raise ValueError(f"Missing telemetry VRF: {row[0]}")
    entry = Connection(peer_address=peer)
    if not is_placeholder(port):
        entry["port"] = int(port)
    if not is_placeholder(source):
        entry["source_address"] = source
    if state and not is_placeholder(state):
        entry["state"] = state
    connections = vrfs.setdefault(vrf, Vrf()).setdefault("connections", {})
    add(connections, index, entry, row[0])


def _transport(vrfs: dict[str, Vrf], row: re.Match[str]) -> None:
    peer, port, vrf, source, protocol, state, profile = row.groups()
    if is_placeholder(vrf):
        raise ValueError(f"Missing telemetry VRF: {row[0]}")
    entry = Transport()
    if not is_placeholder(protocol):
        entry["transport"] = protocol
    if not is_placeholder(state):
        entry["state"] = state
    if profile and not is_placeholder(profile):
        entry["profile"] = profile
    peers = vrfs.setdefault(vrf, Vrf()).setdefault("peers", {})
    sources = peers.setdefault(peer, {}).setdefault(port, {})
    add(sources, source, entry, row[0])


@register(OS.CISCO_IOSXE, "show telemetry internal connection")
class ShowTelemetryInternalConnectionParser(
    BaseParser[
        ShowTelemetryInternalConnectionResult,
        "ShowTelemetryInternalConnectionResultWithNulls",
    ]
):
    """Parse internal telemetry connections and transport profiles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryInternalConnectionResult:
        """Use the table heading to distinguish indexed and transport rows."""
        lines = cli_lines(output, aligned=True)
        vrfs: dict[str, Vrf] = {}
        if lines and lines[0].strip() == "Telemetry connections":
            heading = "Index Peer Address Port VRF Source Address State"
            pattern, insert = _INDEXED, _indexed
            gaps = (5, 31, 37, 41, 68)
        elif lines and lines[0].strip() == "Telemetry connection":
            heading = "Peer Address Port VRF Source Address Transport State Profile"
            pattern, insert = _TRANSPORT, _transport
            gaps = (14, 20, 24, 40, 51, 65)
            lines = _transport_lines(lines)
        else:
            raise ValueError(f"Expected telemetry connection heading: {lines[:1]}")
        if len(lines) < 2 or " ".join(lines[1].split()) != heading:
            raise ValueError(f"Invalid telemetry columns: {lines[1:2]}")
        # The CLI starts data one space before the corresponding header labels.
        body = "\n".join(_aligned(line, gaps) for line in lines[1:])
        for row in table_rows(body, (heading,), pattern):
            insert(vrfs, row)
        if not vrfs:
            raise ValueError("No telemetry connections")
        return ShowTelemetryInternalConnectionResult(vrfs=vrfs)
