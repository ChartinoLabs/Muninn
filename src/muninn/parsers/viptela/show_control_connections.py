"""Parse ``show control connections`` on Cisco SD-WAN Manager and Controller."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.viptela._common import EMPTY, tables
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_control_connections import (
        ShowControlConnectionsResultWithNulls,
    )

WanIndex = Annotated[str, SchemaDoc("WAN instance index.")]
PeerType = Annotated[str, SchemaDoc("Peer type.")]
SystemIp = Annotated[str, SchemaDoc("Peer system IP address.")]


class ControlConnection(TypedDict):
    """One control connection to a peer."""

    protocol: str
    configured_system_ip: NotRequired[str]
    site_id: int
    domain_id: int
    private_ip: str
    private_port: int
    public_ip: str
    public_port: int
    organization: str
    remote_color: str
    state: str
    uptime: str


class ShowControlConnectionsResult(TypedDict):
    """Control connections by WAN instance, then peer type, then peer system IP."""

    connections: dict[WanIndex, dict[PeerType, dict[SystemIp, ControlConnection]]]


@register(OS.CISCO_VIPTELA, "show control connections")
class ShowControlConnectionsParser(
    BaseParser[ShowControlConnectionsResult, "ShowControlConnectionsResultWithNulls"]
):
    """Read each peer's type, addresses, ports, color, state and uptime."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowControlConnectionsResult:
        """Manager tables add a CONFIGURED SYSTEM IP column after SYSTEM IP."""
        connections: dict[str, dict[str, dict[str, ControlConnection]]] = {}
        for header, rows in tables(output):
            if "PEER" not in header or "STATE" not in header:
                continue
            configured = "CONFIGURED" in header
            width = 15 if configured else 14
            for row in rows:
                if len(row) != width:
                    continue
                if configured:
                    extra, row = row[4], row[:4] + row[5:]
                connection = ControlConnection(
                    protocol=row[2],
                    site_id=int(row[4]),
                    domain_id=int(row[5]),
                    private_ip=row[6],
                    private_port=int(row[7]),
                    public_ip=row[8],
                    public_port=int(row[9]),
                    organization=row[10],
                    remote_color=row[11],
                    state=row[12],
                    uptime=row[13],
                )
                if configured and extra not in EMPTY:
                    connection["configured_system_ip"] = extra
                connections.setdefault(row[0], {}).setdefault(row[1], {})[row[3]] = (
                    connection
                )
        if not connections:
            raise ValueError("No control connections in the output")
        return ShowControlConnectionsResult(connections=connections)
