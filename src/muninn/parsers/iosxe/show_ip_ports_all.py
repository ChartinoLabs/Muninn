"""Parse IOS-XE 'show ip ports all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import NUMBER, add, present, table_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ports_all import ShowIpPortsAllResultWithNulls

Protocol = Annotated[str, SchemaDoc("Transport protocol as printed.")]
LocalEndpoint = Annotated[str, SchemaDoc("Local address and port as printed.")]
ForeignEndpoint = Annotated[str, SchemaDoc("Foreign address and port as printed.")]
Program = Annotated[str, SchemaDoc("Program name, including any IOS prefix.")]


class PortEntry(TypedDict):
    """Process and state for an endpoint pair."""

    state: NotRequired[str]
    pid: NotRequired[int]


class ShowIpPortsAllResult(TypedDict):
    """Listeners and connections by protocol, local address, peer and program."""

    protocols: dict[
        Protocol, dict[LocalEndpoint, dict[ForeignEndpoint, dict[Program, PortEntry]]]
    ]


_ENDPOINT = r"[\da-fA-F:.*]+:(?:\d+|\*)"
_ROW = re.compile(
    rf"(\S+)\s+({_ENDPOINT})\s+({_ENDPOINT})\s+"
    rf"(?:(\S+)\s+)?(?:({NUMBER})/(.+)|(\[IOS\].+))"
)


@register(OS.CISCO_IOSXE, "show ip ports all")
class ShowIpPortsAllParser(
    BaseParser[ShowIpPortsAllResult, "ShowIpPortsAllResultWithNulls"]
):
    """Parse 'show ip ports all' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpPortsAllResult:
        """Keep distinct processes listening on the same endpoint pair."""
        rows = table_rows(
            output, "Proto Local Address Foreign Address State PID/Program Name"
        )
        if " ".join(rows[0].split()) == "TCB Local Address Foreign Address (state)":
            rows.pop(0)
        result = ShowIpPortsAllResult(protocols={})
        for line in rows:
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid port: {line}")
            proto, local, foreign, state, pid, program, ios_program = match.groups()
            entry = PortEntry()
            if state and present(state):
                entry["state"] = state
            if pid and present(pid):
                entry["pid"] = int(pid)
            peers = result["protocols"].setdefault(proto, {}).setdefault(local, {})
            add(peers.setdefault(foreign, {}), program or ios_program, entry, line)
        if not result["protocols"]:
            raise ValueError("No port entries")
        return result
