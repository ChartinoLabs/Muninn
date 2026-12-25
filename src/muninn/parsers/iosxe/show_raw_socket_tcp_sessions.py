"""Parse IOS-XE raw-socket TCP listeners and connections."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._raw_socket import numbers, rows
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_raw_socket_tcp_sessions import (
        ShowRawSocketTcpSessionsResultWithNulls,
    )

SocketNumber = Annotated[str, SchemaDoc("Raw TCP socket number.")]


class TcpSession(TypedDict, total=False):
    """Listener or connected socket with its serial interface and timers."""

    interface: Required[str]
    tty: int
    mode: str
    local_ip_addr: str
    local_port: int
    dest_ip_addr: str
    dest_port: int
    state: str
    up_time: str
    idle_time: str
    timeout_seconds: int


class ShowRawSocketTcpSessionsResult(TypedDict, total=False):
    """Sockets grouped by named VRF or listed directly for blank VRF cells."""

    vrfs: dict[VrfName, dict[SocketNumber, TcpSession]]
    sockets: dict[SocketNumber, TcpSession]


_COLUMNS = (
    "Interface tty/(Idx) vrf_name socket mode local_ip_addr local_port "
    "dest_ip_addr dest_port up_time idle_time/timeout"
)


def _timers(entry: TcpSession, timers: str, line: str) -> None:
    match = re.fullmatch(rf"({PLACEHOLDER}|[^/]+)/(?:(\d+)sec|{PLACEHOLDER})", timers)
    if not match:
        raise ValueError(f"Invalid idle time/timeout: {line}")
    if not is_placeholder(match[1]):
        entry["idle_time"] = match[1]
    if match[2] is not None:
        entry["timeout_seconds"] = int(match[2])


def _session(line: str, cells: list[str]) -> TcpSession:
    interface, tty, _, _, mode, local, port, dest, dest_port, up_time, timers = cells
    ports = numbers(line, tty=tty, local_port=port, dest_port=dest_port)
    entry = cast(TcpSession, {"interface": interface, **ports})
    if mode:
        entry["mode"] = mode
    if local:
        entry["local_ip_addr"] = local
    if dest:
        if IPV4_ADDRESS_RE.fullmatch(dest):
            entry["dest_ip_addr"] = dest
        else:
            entry["state"] = dest
    if up_time:
        entry["up_time"] = up_time
    if timers:
        _timers(entry, timers, line)
    return entry


@register(OS.CISCO_IOSXE, "show raw-socket tcp sessions")
class ShowRawSocketTcpSessionsParser(
    BaseParser[
        ShowRawSocketTcpSessionsResult, "ShowRawSocketTcpSessionsResultWithNulls"
    ]
):
    """Parse 'show raw-socket tcp sessions'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowRawSocketTcpSessionsResult:
        """Index sockets without inventing a name for an unreported VRF."""
        result: ShowRawSocketTcpSessionsResult = {}
        for line, cells in rows(output, "TCP Sessions", _COLUMNS):
            vrf, socket = cells[2:4]
            if not socket.isdecimal():
                raise ValueError(f"Invalid TCP socket: {line}")
            if vrf:
                sockets = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                sockets = result.setdefault("sockets", {})
            add(sockets, socket, _session(line, cells), line)
        return result
