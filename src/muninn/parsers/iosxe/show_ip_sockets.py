"""Parse IOS-XE 'show ip sockets' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import NUMBER, add, present, table_rows
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_sockets import ShowIpSocketsResultWithNulls

Protocol = Annotated[str, SchemaDoc("IP protocol number.")]
LocalAddress = Annotated[str, SchemaDoc("Local IP address or wildcard binding.")]
RemoteAddress = Annotated[str, SchemaDoc("Remote IP address.")]
Port = Annotated[str, SchemaDoc("Socket port number.")]


class Socket(TypedDict):
    """Queue lengths, status, and terminal for a socket."""

    in_queue: NotRequired[int]
    out_queue: NotRequired[int]
    stat: NotRequired[str]
    tty: NotRequired[int]


class ShowIpSocketsResult(TypedDict):
    """Sockets indexed by protocol and both endpoints."""

    sockets: dict[
        Protocol,
        dict[LocalAddress, dict[Port, dict[RemoteAddress, dict[Port, Socket]]]],
    ]


_ROW = re.compile(
    rf"(\S+)\s+({IPV4_ADDRESS})\s+(\d+)\s+(\S+)\s+(\d+)"
    rf"\s+({NUMBER})\s+({NUMBER})\s+(\S+)\s+({NUMBER})"
)


@register(OS.CISCO_IOSXE, "show ip sockets")
class ShowIpSocketsParser(
    BaseParser[ShowIpSocketsResult, "ShowIpSocketsResultWithNulls"]
):
    """Parse 'show ip sockets' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpSocketsResult:
        """Read the socket table, retaining the explicit wildcard binding."""
        result = ShowIpSocketsResult(sockets={})
        heading = "Proto Remote Port Local Port In Out Stat TTY OutputIF"
        for line in table_rows(output, heading):
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid socket: {line}")
            proto, remote, rport, local, lport, incoming, outgoing, stat, tty = (
                match.groups()
            )
            bindings = result["sockets"].setdefault(proto, {}).setdefault(local, {})
            peers = bindings.setdefault(lport, {}).setdefault(remote, {})
            entry = Socket()
            if present(incoming):
                entry["in_queue"] = int(incoming)
            if present(outgoing):
                entry["out_queue"] = int(outgoing)
            if present(stat):
                entry["stat"] = stat
            if present(tty):
                entry["tty"] = int(tty)
            add(peers, rport, entry, line)
        return result
