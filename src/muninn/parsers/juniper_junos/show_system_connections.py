"""Parse Junos 'show system connections' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    NUMBER,
    insert,
    match_usage_row,
    output_lines,
    table_rows,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_system_connections import (
        ShowSystemConnectionsResultWithNulls,
    )


ProtocolName = Annotated[str, SchemaDoc("Socket protocol and address family.")]
LocalEndpoint = Annotated[str, SchemaDoc("Local socket address with port.")]
ForeignEndpoint = Annotated[str, SchemaDoc("Foreign socket address with port.")]


class Connection(TypedDict):
    """Queue lengths and connection state."""

    recv_q: NotRequired[int]
    send_q: NotRequired[int]
    state: NotRequired[str]


class ShowSystemConnectionsResult(TypedDict):
    """Sockets by protocol, local endpoint, and foreign endpoint."""

    connections: dict[
        ProtocolName, dict[LocalEndpoint, dict[ForeignEndpoint, Connection]]
    ]


_ROW = re.compile(rf"(\S+)\s+({NUMBER})\s+({NUMBER})\s+(\S+)\s+(\S+)(?:\s+(\S+))?")


@register(OS.JUNIPER_JUNOS, "show system connections")
class ShowSystemConnectionsParser(
    BaseParser[ShowSystemConnectionsResult, "ShowSystemConnectionsResultWithNulls"]
):
    """Parse active Internet connections including servers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.CONNECTIVITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemConnectionsResult:
        """Retain wildcard addresses and distinct clients of the same port."""
        lines = output_lines(output, cls.command)
        if lines[0] != "Active Internet connections (including servers)":
            raise ValueError(f"Missing connections heading: {lines[0]}")
        result = ShowSystemConnectionsResult(connections={})
        for line in table_rows(
            lines[1:], "Proto Recv-Q Send-Q Local Address Foreign Address (state)"
        ):
            proto, recv, send, local, foreign, state = match_usage_row(
                _ROW, line, lines[1], 2
            ).groups()
            entry = Connection()
            if populated(recv):
                entry["recv_q"] = int(recv)
            if populated(send):
                entry["send_q"] = int(send)
            if populated(state):
                entry["state"] = state
            clients = result["connections"].setdefault(proto, {}).setdefault(local, {})
            insert(clients, foreign, entry, line)
        return result
