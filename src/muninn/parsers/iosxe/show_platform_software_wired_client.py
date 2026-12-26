"""Parse IOS-XE 'show platform software wired-client' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS, SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, sparse_row
from ._security import PLACEHOLDER, Lines, has_value, report_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_wired_client import (
        ShowPlatformSoftwareWiredClientResultWithNulls,
    )


ClientId = Annotated[str, SchemaDoc("Wired client ID in hexadecimal.")]


class ClientEntry(TypedDict):
    """Forwarding and access columns for a wired client."""

    mac_address: NotRequired[str]
    fwd: NotRequired[str]
    open_access: NotRequired[str]
    status: NotRequired[str]


class ShowPlatformSoftwareWiredClientResult(TypedDict):
    """Wired clients keyed by ID."""

    clients: dict[ClientId, ClientEntry]


@register(
    OS.CISCO_IOSXE,
    r"show platform software wired-client switch (?P<switch>[^\s|]+) r0",
    doc_template="show platform software wired-client switch <switch> r0",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software wired-client switch (?P<switch>[^\s|]+) f0",
    doc_template="show platform software wired-client switch <switch> f0",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software wired-client (?P<process>[^\s|]+) active",
    doc_template="show platform software wired-client <process> active",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software wired-client (?P<client_id>[^\s|]+)",
    doc_template="show platform software wired-client <client-id>",
)
class ShowPlatformSoftwareWiredClientParser(
    BaseParser[
        ShowPlatformSoftwareWiredClientResult,
        "ShowPlatformSoftwareWiredClientResultWithNulls",
    ]
):
    """Parse 'show platform software wired-client' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareWiredClientResult:
        """Read the extra status column only when advertised."""
        rows = report_rows(output, r"sh(?:ow)? platform software wired-client .+")
        lines = Lines.from_rows([row.rstrip() for row in rows])
        header = lines.expect(
            r"\s*ID\s+(MAC Address)\s+(Fwd)\s+(Open Access)(?:\s+(Status))?"
        )
        gaps = tuple(header.start(i) - 1 for i in range(1, 5) if header[i])
        lines.expect(SEPARATOR_DASH)
        pattern = (
            rf"(0x[\da-fA-F]+)\s+({MAC_ADDRESS}|{PLACEHOLDER})\s+({CELL})\s+({CELL})"
        )
        if header[4]:
            pattern += r"(?:\s+(.+))?"
        clients: dict[str, ClientEntry] = {}
        for raw in lines.rows:
            # Only the aligned tables have room for the ten-character ID.
            line = sparse_row(raw, gaps) if gaps[0] >= 10 else raw
            row = re.fullmatch(pattern, line.strip())
            if not row:
                raise ValueError(f"Invalid wired client: {raw}")
            entry = ClientEntry()
            if has_value(row[2]):
                entry["mac_address"] = row[2]
            if has_value(row[3]):
                entry["fwd"] = row[3]
            if has_value(row[4]):
                entry["open_access"] = row[4]
            if header[4] and row[5] and has_value(row[5]):
                entry["status"] = row[5]
            add(clients, row[1], entry, raw)
        if not clients:
            raise ValueError("Missing wired clients")
        return {"clients": clients}
