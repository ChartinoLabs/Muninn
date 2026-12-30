"""Parser for 'show dlep clients' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines, is_placeholder, read_fields
from ._mpls import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dlep_clients import ShowDlepClientsResultWithNulls

ClientField = Annotated[str, SchemaDoc("Client field or link metric label.")]
ClientEndpoint = Annotated[
    str, SchemaDoc("Client IP address and port separated by a colon.")
]


class DlepClientEntry(TypedDict):
    """One DLEP client entry."""

    client_ip: ClientEndpoint
    tcp_socket_fd: NotRequired[int]
    peer_id: NotRequired[str]
    virtual_template: NotRequired[int]
    description: NotRequired[str]
    heartbeat_ms: NotRequired[int]
    dead_interval_ms: NotRequired[int]
    terminate_ack_ms: NotRequired[int]
    client_up_time_ms: NotRequired[int]
    activity_timeout_seconds: NotRequired[int]
    neighbor_down_ack_seconds: NotRequired[int]
    fields: NotRequired[dict[ClientField, str]]


class DlepClientBlock(TypedDict):
    """DLEP clients for one interface."""

    interface: str
    socket: NotRequired[int]
    server_ip: NotRequired[
        Annotated[str, SchemaDoc("Server IP address and port separated by a colon.")]
    ]
    clients: dict[ClientEndpoint, DlepClientEntry]


class ShowDlepClientsResult(TypedDict):
    """Schema for 'show dlep clients' parsed output."""

    blocks: dict[InterfaceName, DlepClientBlock]


_IF_RE = re.compile(r"^DLEP Clients for Interface\s+(.+)$", re.I | re.M)
_SERVER_RE = re.compile(
    r"^DLEP Server IP=(?P<ip>\S+):(?P<port>\d+)\s+Sock=(?P<sock>\d+)\s*$",
    re.I,
)
_CLIENT_RE = re.compile(
    r"^DLEP Client IP=(?P<ip>\S+):(?P<port>\d+)\s+TCP Socket fd=(?P<fd>\d+)\s*$",
    re.I,
)
_KV_RE = re.compile(r"^\s{2}(.+?):\s+(.*)$")
_METRIC_RE = re.compile(r"^Link\s+(.+?)\s*:\s*(.+)$")


_LOCAL = rf"(?i:DLEP Local IP=(\S+:\d+)\s+Sock={NUMBER})"
_RADIO = rf"(?i:DLEP Local Radio IP=(\S+:\d+)\s+TCP Socket fd={NUMBER})"
_HEADERS = {
    "Peer Timers (all values in milliseconds):",
    "Neighbor Timers (all values in seconds):",
    "Neighbor Timer (all values in seconds):",
    "Supported Metrics:",
}
_FIELDS = {
    "Peer ID": "peer_id",
    "Virtual template": "virtual_template",
    "Description": "description",
    "Heartbeat": "heartbeat_ms",
    "Dead Interval": "dead_interval_ms",
    "Terminate ACK": "terminate_ack_ms",
    "Client UP time": "client_up_time_ms",
    "Activity timeout": "activity_timeout_seconds",
    "Neighbor Down ACK": "neighbor_down_ack_seconds",
}


def _radio(header: re.Match[str], rows: list[str]) -> DlepClientEntry:
    """Read local radio settings and keep link metrics in the released fields map."""
    settings: list[str] = []
    metrics: dict[str, str] = {}
    for line in rows:
        if line in _HEADERS:
            continue
        if metric := _METRIC_RE.fullmatch(line):
            if not is_placeholder(
                metric[2].removesuffix(" bps").removesuffix(" microseconds")
            ):
                add(metrics, metric[1], metric[2], line)
        elif uptime := re.fullmatch(r"Client UP time\s+(.+?)\s+milliseconds", line):
            settings.append(f"Client UP time: {uptime[1]}")
        elif line.startswith("Description:"):
            settings.append(line)
        else:
            settings.extend(
                item.strip().replace("=", ": ", 1) for item in line.split(",")
            )
    numbers = set(_FIELDS.values()) - {"peer_id", "description"}
    entry = cast(
        DlepClientEntry,
        read_fields(settings, _FIELDS, numbers, strict=True, unique_labels=True),
    )
    entry["client_ip"] = header[1]
    if header[2]:
        entry["tcp_socket_fd"] = int(header[2])
    if metrics:
        entry["fields"] = metrics
    return entry


def _local_radios(output: str) -> ShowDlepClientsResult:
    """Read the Local/Local Radio layout, including tab-indented metrics."""
    rows = cli_lines(output)
    if rows and rows[0] == "DLEP Clients for all interfaces:":
        rows.pop(0)
    interfaces: dict[str, DlepClientBlock] = {}
    for header, body in blocks(rows, _IF_RE.pattern):
        name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        block = DlepClientBlock(interface=name, clients={})
        if body and (server := re.fullmatch(_LOCAL, body[0])):
            block["server_ip"] = server[1]
            if server[2]:
                block["socket"] = int(server[2])
            body.pop(0)
        for radio, fields in blocks(body, _RADIO):
            add(block["clients"], radio[1], _radio(radio, fields), radio[0])
        if not block["clients"] and "server_ip" not in block:
            raise ValueError(f"Missing DLEP endpoints: {header[0]}")
        add(interfaces, name, block, header[0])
    if not interfaces:
        raise ValueError("No DLEP client blocks parsed")
    return {"blocks": interfaces}


class _DlepClientChunk:
    """Parse one DLEP clients interface chunk."""

    __slots__ = ("iface", "server", "clients", "current")

    def __init__(self, iface: str) -> None:
        self.iface = iface
        self.server: str | None = None
        self.clients: dict[str, DlepClientEntry] = {}
        self.current: DlepClientEntry | None = None

    def feed(self, line: str) -> None:
        s = line.rstrip()
        if not s.strip():
            return
        st = s.strip()
        if self._feed_server(st):
            return
        if self._feed_client(st):
            return
        self._feed_fields(s)

    def _feed_server(self, st: str) -> bool:
        sm = _SERVER_RE.match(st)
        if not sm:
            return False
        self.server = f"{sm.group('ip')}:{sm.group('port')}"
        return True

    def _feed_client(self, st: str) -> bool:
        cm = _CLIENT_RE.match(st)
        if not cm:
            return False
        entry = DlepClientEntry(
            client_ip=f"{cm.group('ip')}:{cm.group('port')}",
        )
        self.clients[entry["client_ip"]] = entry
        self.current = entry
        return True

    def _feed_fields(self, s: str) -> None:
        if self.current is None:
            return
        mm = _METRIC_RE.match(s[2:]) if s[:2].isspace() else None
        if mm:
            self.current.setdefault("fields", {})[mm.group(1).strip()] = mm.group(
                2
            ).strip()
            return
        km = _KV_RE.match(s)
        if km:
            self.current.setdefault("fields", {})[km.group(1).strip()] = km.group(
                2
            ).strip()

    def build(self) -> DlepClientBlock | None:
        if not self.server and not self.clients:
            return None
        block = DlepClientBlock(interface=self.iface, clients=self.clients)
        if self.server is not None:
            block["server_ip"] = self.server
        return block


def _parse_dlep_client_block(text: str, iface: str) -> DlepClientBlock | None:
    chunk = _DlepClientChunk(iface)
    for line in text.splitlines():
        chunk.feed(line)
    return chunk.build()


@register(OS.CISCO_IOSXE, "show dlep clients")
class ShowDlepClientsParser(
    BaseParser[ShowDlepClientsResult, "ShowDlepClientsResultWithNulls"]
):
    """Parser for 'show dlep clients' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowDlepClientsResult:
        """Parse 'show dlep clients' output."""
        matches = list(_IF_RE.finditer(output))
        blocks: dict[str, DlepClientBlock] = {}
        for i, m in enumerate(matches):
            iface = m.group(1).strip()
            start = m.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(output)
            chunk = output[start:end]
            b = _parse_dlep_client_block(chunk, iface)
            if b:
                blocks[b["interface"]] = b
        if not blocks:
            if re.search(r"(?im)^[ \t]*DLEP Local (?:Radio )?IP=", output):
                return _local_radios(output)
            msg = "No DLEP client blocks parsed"
            raise ValueError(msg)
        return {"blocks": blocks}
