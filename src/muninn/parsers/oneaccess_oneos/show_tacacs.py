"""Parse OneAccess OneOS 'show tacacs' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    insert,
    labeled,
    lines,
    require,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_tacacs import ShowTacacsResultWithNulls

ServerAddress = Annotated[str, SchemaDoc("TACACS+ server address.")]


class Server(TypedDict):
    """Server port and counters."""

    port: NotRequired[int]
    sockets_open: NotRequired[int]
    sockets_closed: NotRequired[int]
    sockets_aborted: NotRequired[int]
    sockets_error: NotRequired[int]
    sockets_timeout: NotRequired[int]
    connect_fails: NotRequired[int]
    packets_sent: NotRequired[int]
    packets_received: NotRequired[int]


class ShowTacacsResult(TypedDict):
    """TACACS+ socket and packet counters by server."""

    servers: dict[ServerAddress, Server]


_LABELS = {
    "Server port": "port",
    **{
        "Number of " + name: name.replace(" ", "_")
        for name in (
            "sockets open",
            "sockets closed",
            "sockets aborted",
            "sockets error",
            "sockets timeout",
            "connect fails",
            "packets sent",
            "packets received",
        )
    },
}


@register(OS.ONEACCESS_ONEOS, "show tacacs")
class ShowTacacsParser(BaseParser[ShowTacacsResult, "ShowTacacsResultWithNulls"]):
    """Parse 'show tacacs'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowTacacsResult:
        """Read TACACS+ socket and packet counters by server."""
        rows = lines(output, cls.command)
        require(r"TACACS\+ SERVER Statistics", rows.pop(0))
        if rows:
            require("-+", rows.pop(0))
        result = ShowTacacsResult(servers={})
        for head, data in blocks(
            rows, rf"Tacacs\+ Server\s+Address\s*:\s*({IPV4_ADDRESS})"
        ):
            stats = labeled(data, _LABELS, dict.fromkeys(_LABELS.values(), int))
            if not stats:
                raise ValueError(f"Missing server counters: {head[0]}")
            insert(result["servers"], head[1], cast(Server, stats), head[0])
        return result
