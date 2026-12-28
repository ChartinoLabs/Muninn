"""Parse IOS-XE show tacacs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_tacacs import TacacsServerEntry, parse_tacacs_block
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_tacacs import ShowTacacsResultWithNulls

ServerAddress = Annotated[str, SchemaDoc("TACACS+ server address or hostname.")]
ServerPort = Annotated[str, SchemaDoc("TACACS+ server port number.")]


class ShowTacacsResult(TypedDict):
    """Fields reported by show tacacs."""

    servers: dict[ServerAddress, dict[ServerPort, TacacsServerEntry]]


@register(OS.CISCO_IOSXE, "show tacacs private")
@register(OS.CISCO_IOSXE, "show tacacs public")
@register(OS.CISCO_IOSXE, r"show tacacs")
class ShowTacacsParser(BaseParser[ShowTacacsResult, "ShowTacacsResultWithNulls"]):
    """Parse show tacacs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowTacacsResult:
        """Extract structured data from the CLI reply."""
        servers: dict[str, dict[str, TacacsServerEntry]] = {}
        for block in re.split(r"(?im)^Tacacs\+\s+Server\s+-.*$", output):
            parsed = parse_tacacs_block(block.splitlines())
            if parsed:
                address, entry = parsed
                servers.setdefault(address, {})[str(entry["server_port"])] = entry
        if not servers:
            msg = "No TACACS+ servers found"
            raise ValueError(msg)
        return {"servers": servers}
