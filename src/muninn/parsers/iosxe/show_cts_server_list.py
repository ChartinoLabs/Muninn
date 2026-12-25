"""Parse IOS-XE show cts server-list output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cts_servers import (
    HttpEndpoint,
    ListName,
    ServerList,
    ServerName,
    installed_lists,
    read_endpoint,
    read_servers,
)
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_server_list import ShowCtsServerListResultWithNulls


class HttpServer(HttpEndpoint):
    """HTTP server state and endpoint settings."""

    state: str


class ShowCtsServerListResult(TypedDict):
    """HTTP server list or RADIUS settings and server lists."""

    http_servers: NotRequired[dict[ServerName, HttpServer]]
    radius_load_balance: NotRequired[str]
    method: NotRequired[str]
    batch_size: NotRequired[int]
    ignore_preferred_server: NotRequired[bool]
    server_group_deadtime_seconds: NotRequired[int]
    server_group_deadtime_default: NotRequired[bool]
    automated_test_deadtime_seconds: NotRequired[int]
    automated_test_idle_time_minutes: NotRequired[int]
    automated_test: NotRequired[str]
    automated_test_default: NotRequired[bool]
    preferred_list: NotRequired[ServerList]
    installed_lists: NotRequired[dict[ListName, ServerList]]


def _http(lines: Lines) -> dict[str, HttpServer]:
    servers: dict[str, HttpServer] = {}
    while header := lines.take(r"Server Name\s*:\s*(\S+)"):
        if header[1] in servers:
            raise ValueError(f"Duplicate HTTP server: {header[0]}")
        server = HttpServer(state=lines.expect(r"Server State\s*:\s*(.+)")[1])
        read_endpoint(lines, server)
        if chain := lines.value(r"Trustpoint chain\s*:\s*(.+)"):
            server["trustpoint_chain"] = chain
        servers[header[1]] = server
    if not servers:
        raise ValueError(f"Expected HTTP server, got: {lines.next_line}")
    return servers


def _liveness(lines: Lines, result: ShowCtsServerListResult) -> None:
    if group := lines.take(rf"Server Group Deadtime = {NUMBER} secs( \(default\))?"):
        if group[1]:
            result["server_group_deadtime_seconds"] = int(group[1])
        if group[2]:
            result["server_group_deadtime_default"] = True
    prefix = "Global Server Liveness Automated Test"
    if (deadtime := lines.number(prefix + r" Deadtime = (.+) secs")) is not None:
        result["automated_test_deadtime_seconds"] = deadtime
    if (idle := lines.number(prefix + r" Idle Time = (.+) mins")) is not None:
        result["automated_test_idle_time_minutes"] = idle
    if state := lines.take(prefix + r" = (.+?)( \(default\))?"):
        if has_value(state[1]):
            result["automated_test"] = state[1]
        if state[2]:
            result["automated_test_default"] = True


def _radius(lines: Lines) -> ShowCtsServerListResult:
    load = lines.expect("CTS Server Radius Load Balance = (.+)")
    result = ShowCtsServerListResult(radius_load_balance=load[1])
    if method := lines.value("Method = (.+)"):
        result["method"] = method
    if (size := lines.number("Batch size = (.+)")) is not None:
        result["batch_size"] = size
    if lines.take("Ignore preferred server"):
        result["ignore_preferred_server"] = True
    _liveness(lines, result)
    if preferred := lines.take(rf"Preferred list, {NUMBER} server\(s\):"):
        result["preferred_list"] = read_servers(lines, preferred[1])
    if lists := installed_lists(lines):
        result["installed_lists"] = lists
    return result


@register(OS.CISCO_IOSXE, "show cts server-list")
class ShowCtsServerListParser(
    BaseParser[ShowCtsServerListResult, "ShowCtsServerListResultWithNulls"]
):
    """Parse show cts server-list."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsServerListResult:
        """Read the HTTP or RADIUS layout."""
        lines = Lines.cts(output, "show cts server-list")
        if lines.take("HTTP Server-list:"):
            result = ShowCtsServerListResult(http_servers=_http(lines))
        else:
            result = _radius(lines)
        lines.finish()
        return result
