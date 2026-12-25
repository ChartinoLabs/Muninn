"""Parse locally configured IOS-XE raw-socket TCP clients."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._raw_socket import numbers, rows
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_raw_socket_tcp_sessions_local import (
        ShowRawSocketTcpSessionsLocalResultWithNulls,
    )

DestinationAddress = Annotated[str, SchemaDoc("TCP destination IP address.")]
DestinationPort = Annotated[str, SchemaDoc("TCP destination port number.")]


class TcpClient(TypedDict, total=False):
    """Locally configured client for one TCP destination."""

    tty: int
    local_ip: str
    local_port: int
    state: str


class ShowRawSocketTcpSessionsLocalResult(TypedDict):
    """Clients by interface, destination IP address, and destination port."""

    interfaces: dict[
        InterfaceName, dict[DestinationAddress, dict[DestinationPort, TcpClient]]
    ]


_COLUMNS = "Interface tty dest_ip dest_port local_ip local_port state"


@register(OS.CISCO_IOSXE, "show raw-socket tcp sessions local")
class ShowRawSocketTcpSessionsLocalParser(
    BaseParser[
        ShowRawSocketTcpSessionsLocalResult,
        "ShowRawSocketTcpSessionsLocalResultWithNulls",
    ]
):
    """Parse 'show raw-socket tcp sessions local'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowRawSocketTcpSessionsLocalResult:
        """Retain client state independently for each destination port."""
        result = ShowRawSocketTcpSessionsLocalResult(interfaces={})
        for line, cells in rows(
            output, "Locally configured TCP client State", _COLUMNS
        ):
            interface, tty, dest, port, local, local_port, state = cells
            if not IPV4_ADDRESS_RE.fullmatch(dest) or not port.isdecimal():
                raise ValueError(f"Invalid TCP destination: {line}")
            entry = cast(TcpClient, numbers(line, tty=tty, local_port=local_port))
            if local:
                entry["local_ip"] = local
            if state:
                entry["state"] = state
            destinations = result["interfaces"].setdefault(interface, {})
            add(destinations.setdefault(dest, {}), port, entry, line)
        return result
