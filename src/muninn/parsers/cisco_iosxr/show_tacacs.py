"""Parse IOS-XR show tacacs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._cli_lines import check_new, fields, placeholder

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_tacacs import TacacsWithNulls

ServerAddress = Annotated[
    str,
    SchemaDoc("TACACS+ server address or hostname with an optional slash and mask."),
]


class Server(TypedDict, total=False):
    """Server counters and connection attributes."""

    scope: str
    opens: int
    closes: int
    aborts: int
    errors: int
    packets_in: int
    packets_out: int
    status: str
    single_connect: bool | str
    family: str
    idle_timeout: int
    on_hold: bool
    connection_attempted: str
    connection_timeout: int
    connection_failure: int
    connection_disconnect: int
    receive_error: int
    receive_timeout: int
    send_timeout: int


class Tacacs(TypedDict):
    """Servers with and without an explicit VRF."""

    vrfs: NotRequired[dict[VrfName, dict[ServerAddress, Server]]]
    servers: NotRequired[dict[ServerAddress, Server]]


_HEADER = re.compile(
    r"Server:\s+(\S+)(?: vrf=(\S+)(?: \[([^\]]+)\])?)?(?:\s+(opens=.*))?"
)


_CONNECTION_FIELDS = (
    r"idle-timeout=(?P<n_idle_timeout>\S+)",
    r"connection-attempted=(?P<connection_attempted>.+)",
    r"connection-timeout=(?P<n_connection_timeout>\S+)",
    r"connection-failure=(?P<n_connection_failure>\S+)",
    r"connection-disconnect=(?P<n_connection_disconnect>\S+)",
    r"receive-error=(?P<n_receive_error>\S+)",
    r"receive-timeout=(?P<n_receive_timeout>\S+)",
    r"send-timeout=(?P<n_send_timeout>\S+)",
)


def _connection(line: str, server: Server) -> None:
    stats, sep, hold = line.partition("on-hold=")
    if stats and not fields(server, stats.rstrip(), _CONNECTION_FIELDS):
        return
    if sep and not placeholder(hold):
        check_new(server, "on_hold", line)
        if hold not in {"true", "false"}:
            raise ValueError(line)
        server["on_hold"] = hold == "true"


def _read_stats(line: str, server: Server) -> None:
    if m := re.match(r"opens=(\d+) closes=(\d+) aborts=(\d+) errors=(\d+)\b", line):
        server.update(
            opens=int(m[1]), closes=int(m[2]), aborts=int(m[3]), errors=int(m[4])
        )
    elif m := re.match(r"packets in=(\d+) packets out=(\d+)\b", line):
        server.update(packets_in=int(m[1]), packets_out=int(m[2]))
    elif m := re.match(r"status=(.+?) single-connect=(\S+) family=(\S+)", line):
        mode = m[2]
        server.update(status=m[1], family=m[3])
        if mode.lower() not in {"-", "none", "n/a"}:
            server["single_connect"] = (
                mode == "true" if mode in {"true", "false"} else mode
            )
    elif line.startswith(("opens=", "packets in=", "status=")):
        raise ValueError(f"Invalid TACACS statistics: {line}")
    else:
        _connection(line, server)


@register(OS.CISCO_IOSXR, "show tacacs")
class ShowTacacsParser(BaseParser[Tacacs, "TacacsWithNulls"]):
    """Parse show tacacs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> Tacacs:
        """Read IOS-XR tacacs output."""
        result: Tacacs = {}
        server: Server | None = None
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Server:"):
                m = _HEADER.fullmatch(line)
                if not m or server == {}:
                    raise ValueError(f"Invalid TACACS block: {line}")
                servers = (
                    result.setdefault("vrfs", {}).setdefault(m[2], {})
                    if m[2]
                    else result.setdefault("servers", {})
                )
                if m[1] in servers:
                    raise ValueError(f"Duplicate server: {line}")
                server = servers[m[1]] = {}
                if m[3]:
                    server["scope"] = m[3]
                line = m[4] or ""
            if server is not None:
                _read_stats(line, server)
        if not server:
            raise ValueError("No TACACS server statistics")
        return result
