"""Parse Check Point Gaia 'show ntp servers' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import (
    aligned_rows,
    columns,
    insert,
    lines,
    number,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_ntp_servers import (
        ShowNtpServersResultWithNulls,
    )


Server = Annotated[str, SchemaDoc("NTP server address or hostname.")]


class NtpServer(TypedDict, total=False):
    """Type and NTP version of a server."""

    type: str
    version: int


class ShowNtpServersResult(TypedDict):
    """NTP servers by address or hostname."""

    servers: dict[Server, NtpServer]


@register(OS.CHECKPOINT_GAIA, "show ntp servers")
class ShowNtpServersParser(
    BaseParser[ShowNtpServersResult, "ShowNtpServersResultWithNulls"]
):
    """Parse 'show ntp servers'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNtpServersResult:
        """Parse the output of 'show ntp servers'."""
        rows = lines(output, cls.command)
        servers: dict[str, NtpServer] = {}
        labels = ("IP Address", "Type", "Version")
        for row, header in aligned_rows(rows, labels):
            match = re.fullmatch(r"(\S+)\s+(\S+)\s+(\S+)", row)
            if match:
                address, kind, version = match.groups()
            else:
                cells = columns(row, header, labels)
                address, kind, version = cells
                if not (kind or version) or any(
                    populated(v) and len(v.split()) > 1 for v in cells
                ):
                    raise ValueError(f"Invalid NTP server: {row}")
            entry = NtpServer()
            if populated(kind):
                entry["type"] = kind
            if populated(version):
                entry["version"] = number(version, row)
            insert(servers, address, entry, row)
        return {"servers": servers}
