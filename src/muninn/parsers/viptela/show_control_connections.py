"""Parse ``show control connections`` on Cisco SD-WAN."""

import re
from bisect import bisect_right
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.iosxe._sdwan import insert, read_columns, read_heading, read_rows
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
LocalColor = Annotated[str, SchemaDoc("Local transport color.")]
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


class EdgeConnection(TypedDict, total=False):
    """A vEdge connection identified by its local transport color."""

    protocol: str
    site_id: int
    domain_id: int
    private_ip: str
    private_port: int
    public_ip: str
    public_port: int
    organization: str
    proxy: bool
    state: str
    uptime: str
    controller_group_id: int


class ShowControlConnectionsResult(TypedDict):
    """Indexed connections or vEdge peers by type, system IP and local color."""

    connections: NotRequired[
        dict[WanIndex, dict[PeerType, dict[SystemIp, ControlConnection]]]
    ]
    peers: NotRequired[dict[PeerType, dict[SystemIp, dict[LocalColor, EdgeConnection]]]]


_EDGE_FIELDS = {
    "protocol": "token",
    "site_id": "number",
    "domain_id": "number",
    "private_ip": "ip",
    "private_port": "number",
    "public_ip": "ip",
    "public_port": "number",
    "state": "token",
    "uptime": "token",
    "controller_group_id": "number",
}


def _edge_cells(line: str, heading: str) -> list[str]:
    """Restore empty columns in a short row using the printed heading."""
    # A full uptime can run into the controller group ID.
    line = re.sub(r"(\d+:\d\d:\d\d:\d\d)(\d+)$", r"\1 \2", line)
    width = 15 if "ORGANIZATION" in heading else 14
    values = line.split()
    if len(values) >= width and values[-4] in {"Yes", "No", *EMPTY}:
        if width == 15:
            return [*values[:9], " ".join(values[9:-5]), *values[-5:]]
        if len(values) == width:
            return values
        raise ValueError(f"Invalid vEdge row: {line}")

    starts = [
        m.start()
        for m in re.finditer(
            r"(?:SYSTEM|PRIVATE|PUBLIC)\s+IP|LOCAL\s+COLOR|\S+", heading
        )
    ]
    values = ["-"] * width
    last = -1
    for cell in re.finditer(r"\S+", line):
        index = bisect_right(starts, cell.start()) - 1
        if width == 15 and index == last == 9:
            values[index] += " " + cell[0]
            continue
        if index <= last:
            raise ValueError(f"Misaligned vEdge row: {line}")
        values[index] = cell[0]
        last = index
    return values


def _edge_row(line: str, heading: str) -> tuple[str, str, str, EdgeConnection]:
    row = _edge_cells(line, heading)
    organization = row[9] if "ORGANIZATION" in heading else ""
    if any(not populated(value) for value in (row[0], row[1], row[2], row[-5])):
        raise ValueError(f"Invalid vEdge row: {line}")
    color, proxy, state, uptime, group = row[-5:]
    values = [row[1], *row[3:9], state, uptime, group]
    entry = read_columns(line, values, _EDGE_FIELDS)
    if proxy not in EMPTY and populated(proxy):
        if proxy not in {"Yes", "No"}:
            raise ValueError(f"Invalid proxy state: {line}")
        entry["proxy"] = proxy == "Yes"
    if populated(organization) and organization not in EMPTY:
        entry["organization"] = organization
    return row[0], row[2], color, cast(EdgeConnection, entry)


def _edge_connections(output: str) -> ShowControlConnectionsResult:
    rows = read_rows(output, "control connections")
    organization = (
        "ORGANIZATION " if len(rows) > 2 and "ORGANIZATION" in rows[2] else ""
    )
    heading = read_heading(
        rows,
        "PEER PEER CONTROLLER",
        "PEER PEER PEER SITE DOMAIN PEER PRIV PEER PUB GROUP",
        "TYPE PROT SYSTEM IP ID ID PRIVATE IP PORT PUBLIC IP PORT "
        f"{organization}LOCAL COLOR PROXY STATE UPTIME ID",
    )
    peers: dict[str, dict[str, dict[str, EdgeConnection]]] = {}
    for line in rows:
        peer, system, color, entry = _edge_row(line, heading)
        colors = peers.setdefault(peer, {}).setdefault(system, {})
        insert(colors, color, entry, line)
    return {"peers": peers}


@register(OS.CISCO_VIPTELA, "show control connections")
class ShowControlConnectionsParser(
    BaseParser[ShowControlConnectionsResult, "ShowControlConnectionsResultWithNulls"]
):
    """Read each peer's type, addresses, ports, color, state and uptime."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowControlConnectionsResult:
        """Manager tables add a CONFIGURED SYSTEM IP column after SYSTEM IP."""
        if re.search(r"LOCAL\s+COLOR\s+PROXY", output):
            return _edge_connections(output)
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
