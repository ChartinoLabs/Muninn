"""Parse Viptela orchestrator peer connections."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._sdwan import insert, read_cells, read_row
from muninn.parsers.iosxe._sdwan_tables import missing, table
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from .show_control_connections import PeerType, SystemIp

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_orchestrator_connections import (
        ShowOrchestratorConnectionsResultWithNulls,
    )

Instance = Annotated[str, SchemaDoc("Orchestrator instance number.")]


class OrchestratorConnection(TypedDict):
    """Peer addresses, connection state, and organization."""

    protocol: str
    site_id: NotRequired[int]
    domain_id: NotRequired[int]
    private_ip: NotRequired[str]
    private_port: NotRequired[int]
    public_ip: NotRequired[str]
    public_port: NotRequired[int]
    remote_color: NotRequired[str]
    state: str
    organization: NotRequired[str]
    uptime: NotRequired[str]


class ShowOrchestratorConnectionsResult(TypedDict):
    """Connections by orchestrator instance, peer type, and system IP."""

    connections: dict[Instance, dict[PeerType, dict[SystemIp, OrchestratorConnection]]]


_FIELDS = {
    "site_id": "number",
    "domain_id": "number",
    "private_ip": "token",
    "private_port": "number",
    "public_ip": "token",
    "public_port": "number",
    "remote_color": "token",
    "state": "token",
}


def _connection(row: re.Match[str], header: str, end: int) -> OrchestratorConnection:
    """Separate the optional organization and uptime from the peer columns."""
    # A long state or color can push the last two columns to the right.
    tail = row[0][end:].strip()
    body = row[0][:end].rstrip()
    if len(body.split()) >= 12:
        parts = row[0].split(maxsplit=12)
        tail = parts[12] if len(parts) == 13 else ""
        body = row[0].removesuffix(tail).rstrip()
    match = re.fullmatch(r"(?:\S+\s+){4}(?P<cells>.+)", body)
    if not match:
        raise ValueError(f"Invalid connection: {row[0]}")
    fields = read_cells(match, header, _FIELDS)
    if "state" not in fields:
        raise ValueError(f"Missing connection state: {row[0]}")
    entry = cast(OrchestratorConnection, fields)
    entry["protocol"] = row[3]
    if uptime := re.search(r"(?:^|\s+)(\d+(?::\d+){3}|--?|N/A)$", tail):
        if not missing(uptime[1]):
            entry["uptime"] = uptime[1]
        tail = tail[: uptime.start()].strip()
    if not missing(tail):
        entry["organization"] = tail
    return entry


@register(OS.CISCO_VIPTELA, "show orchestrator connections")
class ShowOrchestratorConnectionsParser(
    BaseParser[
        ShowOrchestratorConnectionsResult, "ShowOrchestratorConnectionsResultWithNulls"
    ]
):
    """Read the orchestrator connection table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowOrchestratorConnectionsResult:
        """Keep multiword organization names together."""
        header, rows = table(
            output,
            "INSTANCE TYPE PROTOCOL SYSTEM IP ID ID PRIVATE IP PORT "
            "PUBLIC IP PORT REMOTE COLOR STATE NAME UPTIME",
        )
        header = header.strip()
        end = header.index("NAME")
        result = ShowOrchestratorConnectionsResult(connections={})
        while rows:
            rows[0] = rows[0].strip()
            row = read_row(rows, r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?P<cells>.+)")
            peers = result["connections"].setdefault(row[1], {}).setdefault(row[2], {})
            entry = _connection(row, header[:end].rstrip(), end)
            insert(peers, row[4], entry, row[0])
        return result
