"""Parse IOS-XE show ip http server all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import IP_ADDRESS, NUMBER, PLACEHOLDER, Lines, has_value
from .show_ip_http_server_status import (
    ShowIpHttpServerStatusParser,
    ShowIpHttpServerStatusResult,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_http_server_all import (
        ShowIpHttpServerAllResultWithNulls,
    )


ModuleName = Annotated[str, SchemaDoc("HTTP application session module name.")]
LocalAddress = Annotated[str, SchemaDoc("Local HTTP connection IP address.")]
LocalPort = Annotated[str, SchemaDoc("Local HTTP connection port.")]
RemoteAddress = Annotated[str, SchemaDoc("Remote HTTP connection IP address.")]
RemotePort = Annotated[str, SchemaDoc("Remote HTTP connection port.")]


class Module(TypedDict):
    """HTTP and HTTPS status of an application module."""

    handle: NotRequired[int]
    status: NotRequired[str]
    secure_status: NotRequired[str]
    description: NotRequired[str]


class ByteCounts(TypedDict, total=False):
    """Byte counts for an HTTP connection."""

    in_bytes: int
    out_bytes: int


Connections = dict[
    LocalAddress, dict[LocalPort, dict[RemoteAddress, dict[RemotePort, ByteCounts]]]
]


class HistoryEntry(ByteCounts):
    """Ended connection in history order."""

    local_ip_address: str
    local_port: int
    remote_ip_address: str
    remote_port: int
    end_time: NotRequired[str]


class NginxCounters(TypedDict, total=False):
    """Internal Nginx connection pool counters."""

    pool: int
    active_connection: int
    pool_available: int
    maximum_connection_hit: int


class Statistics(TypedDict, total=False):
    """Connection and request statistics."""

    accepted_connections_total: int
    accepts: int
    handled: int
    requests: int
    reading: int
    writing: int
    waiting: int


class ShowIpHttpServerAllResult(ShowIpHttpServerStatusResult):
    """Server settings, modules, counters, and connection tables."""

    application_session_modules: dict[ModuleName, Module]
    current_connections: NotRequired[Connections]
    nginx_internal_counters: NotRequired[NginxCounters]
    statistics: NotRequired[Statistics]
    history: NotRequired[list[HistoryEntry]]
    conn_history_current_pos: NotRequired[int]
    help_path: NotRequired[str]


_MODULES = "HTTP server application session modules:"
_COLUMNS = r"local-ipaddress:port\s+remote-ipaddress:port\s+in-bytes\s+out-bytes"
_CONNECTION = rf"({IP_ADDRESS}):(\d+)\s+({IP_ADDRESS}):(\d+)\s+{NUMBER}\s+{NUMBER}"


def _module(row: re.Match[str], header: str) -> Module:
    entry = Module()
    if has_value(row[2]):
        entry["handle"] = int(row[2])
    values = row[3] or ""
    # In the aligned report, a blank status leaves the following cells
    # in place. The compact report separates all cells by a single space.
    offset = row.start(3) - row.start(2)
    secure = header.index("Secure-status") - header.index("Handle")
    cells = values.split(None, 2)
    if "  " in header:
        cells = ["", "", ""]
        for token in re.finditer(r"\S+", values):
            pos = offset + token.start()
            if pos >= secure + len("Secure-status"):
                cells[2] = values[token.start() :]
                break
            index = int(pos >= secure)
            if cells[index]:
                raise ValueError(f"Invalid HTTP module: {row[0]}")
            cells[index] = token[0]
    if cells and has_value(cells[0]):
        entry["status"] = cells[0]
    if len(cells) > 1 and has_value(cells[1]):
        entry["secure_status"] = cells[1]
    if len(cells) > 2 and has_value(cells[2]):
        entry["description"] = cells[2]
    return entry


def _modules(lines: Lines) -> dict[str, Module]:
    header = lines.expect(
        r"Session module Name\s+Handle\s+Status\s+Secure-status\s+Description"
    )
    modules: dict[str, Module] = {}
    pattern = rf"(\S+)\s+(\d+|{PLACEHOLDER})(?:\s+(.+))?"
    # The aligned heading has one leading space removed by Lines.
    width = header[0].index("Handle") + 1
    while lines.rows:
        line = lines.next_line
        if "  " in header[0] and re.fullmatch(rf"\S{{{width}}}\d+\s+.+", line):
            lines.rows[0] = line[:width] + " " + line[width:]
        if (
            len(lines.rows) > 1
            and re.fullmatch(r"\S+", lines.next_line)
            and re.fullmatch(pattern, lines.next_line + " " + lines.rows[1])
        ):
            name = lines.rows.popleft()
            lines.rows[0] = name + " " + lines.rows[0]
        if not (row := lines.take(pattern)):
            break
        add(modules, row[1], _module(row, header[0]), row[0])
    return modules


def _bytes(row: re.Match[str]) -> ByteCounts:
    counts = ByteCounts()
    if row[5]:
        counts["in_bytes"] = int(row[5])
    if row[6]:
        counts["out_bytes"] = int(row[6])
    return counts


def _connections(lines: Lines) -> Connections:
    lines.expect(_COLUMNS)
    connections: Connections = {}
    while row := lines.take(_CONNECTION):
        remotes = connections.setdefault(row[1], {}).setdefault(row[2], {})
        counts = _bytes(row)
        add(remotes.setdefault(row[3], {}), row[4], counts, row[0])
    return connections


def _history(lines: Lines) -> list[HistoryEntry]:
    lines.expect(_COLUMNS + r"\s+end-time")
    entries = []
    while row := lines.take(
        _CONNECTION + rf"(?:\s+(?:(\d+:\d+:\d+ \d+/\d+)|{PLACEHOLDER}))?"
    ):
        entries.append(
            HistoryEntry(
                local_ip_address=row[1],
                local_port=int(row[2]),
                remote_ip_address=row[3],
                remote_port=int(row[4]),
                **_bytes(row),
            )
        )
        if row[7]:
            entries[-1]["end_time"] = row[7]
    return entries


def _nginx(lines: Lines) -> NginxCounters:
    counters = NginxCounters()
    if (pool := lines.number(r"Nginx pool = (.+)")) is not None:
        counters["pool"] = pool
    if (active := lines.number(r"Active connection = (.+)")) is not None:
        counters["active_connection"] = active
    if (available := lines.number(r"Nginx pool available = (.+)")) is not None:
        counters["pool_available"] = available
    if (hit := lines.number(r"Maxmum connection Hit = (.+)")) is not None:
        counters["maximum_connection_hit"] = hit
    return counters


def _statistics(lines: Lines) -> Statistics:
    stats = Statistics()
    if (total := lines.number(r"Accepted connections total: (.+)")) is not None:
        stats["accepted_connections_total"] = total
    if lines.take("server accepts handled requests"):
        requests = lines.expect(rf"{NUMBER}\s+{NUMBER}\s+{NUMBER}")
        if requests[1]:
            stats["accepts"] = int(requests[1])
        if requests[2]:
            stats["handled"] = int(requests[2])
        if requests[3]:
            stats["requests"] = int(requests[3])
    if states := lines.take(rf"Reading: {NUMBER} Writing: {NUMBER} Waiting: {NUMBER}"):
        if states[1]:
            stats["reading"] = int(states[1])
        if states[2]:
            stats["writing"] = int(states[2])
        if states[3]:
            stats["waiting"] = int(states[3])
    return stats


@register(OS.CISCO_IOSXE, "show ip http server all")
class ShowIpHttpServerAllParser(
    BaseParser[ShowIpHttpServerAllResult, "ShowIpHttpServerAllResultWithNulls"]
):
    """Read HTTP status followed by runtime and history sections."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpHttpServerAllResult:
        """Parse show ip http server all output."""
        rows = cli_lines(output)
        if _MODULES not in rows:
            raise ValueError("Missing HTTP session modules section")
        start = rows.index(_MODULES)
        status = ShowIpHttpServerStatusParser.parse_status(
            "\n".join(rows[:start]), strict=True
        )
        lines = Lines("\n".join(rows[start + 1 :]))
        result = ShowIpHttpServerAllResult(
            application_session_modules=_modules(lines), **status
        )
        if lines.take("HTTP server current connections:"):
            result["current_connections"] = _connections(lines)
        if lines.take("Nginx Internal Counters:"):
            result["nginx_internal_counters"] = _nginx(lines)
        if lines.take("HTTP server statistics:"):
            result["statistics"] = _statistics(lines)
        if lines.take("HTTP server history:"):
            result["history"] = _history(lines)
            if (
                position := lines.number(r"conn_history_current_pos: (.+)")
            ) is not None:
                result["conn_history_current_pos"] = position
        if path := lines.value(r"HTTP server help path:\s*(.*)"):
            result["help_path"] = path
        lines.finish()
        return result
