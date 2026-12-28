"""Parse IOS-XE telemetry connections."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_telemetry_connection_all import (
        ShowTelemetryConnectionAllResultWithNulls,
    )

ConnectionIndex = Annotated[str, SchemaDoc("Telemetry connection index.")]


class Connection(TypedDict):
    """Peer, source, and current connection state."""

    peer_address: str
    port: int
    vrf: str
    marker: NotRequired[
        Annotated[str, SchemaDoc("Marker between VRF and source address.")]
    ]
    source_address: str
    state: str
    state_description: NotRequired[str]


class ShowTelemetryConnectionAllResult(TypedDict):
    """Telemetry connections by index."""

    connections: dict[ConnectionIndex, Connection]


_ROW = re.compile(
    rf"(\d+)\s+({IPV4_ADDRESS})\s+(\d+)\s+(\S+)\s+(?:(\S+)\s+)?"
    rf"({IPV4_ADDRESS})\s+(\S+)(?:\s+(.+))?"
)


@register(
    OS.CISCO_IOSXE,
    r"show telemetry connection (?P<index>\d+) brief",
    doc_template="show telemetry connection <index> brief",
)
@register(OS.CISCO_IOSXE, "show telemetry connection all")
class ShowTelemetryConnectionAllParser(
    BaseParser[
        ShowTelemetryConnectionAllResult, "ShowTelemetryConnectionAllResultWithNulls"
    ]
):
    """Parse the telemetry connection table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTelemetryConnectionAllResult:
        """Keep the full description for each connection."""
        connections: dict[str, Connection] = {}
        for raw in output.splitlines():
            line = raw.strip()
            if (
                not line
                or line == "Telemetry connections"
                or SEPARATOR_DASH_SPACE_RE.fullmatch(line)
            ):
                continue
            if re.match(r"Index\s+Peer Address\s+", line):
                continue
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid connection: {line}")
            index, peer, port, vrf, marker, source, state, description = match.groups()
            if index in connections:
                raise ValueError(f"Duplicate connection: {line}")
            entry = Connection(
                peer_address=peer,
                port=int(port),
                vrf=vrf,
                source_address=source,
                state=state,
            )
            if description:
                entry["state_description"] = description
            if marker:
                entry["marker"] = marker
            connections[index] = entry
        if not connections:
            raise ValueError("No telemetry connections")
        return ShowTelemetryConnectionAllResult(connections=connections)
