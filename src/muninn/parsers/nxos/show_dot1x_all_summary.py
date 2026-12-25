"""Parse NX-OS 'show dot1x all summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.parsers.nxos._fields import add_field, interface_name, table_lines
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_dot1x_all_summary import (
        ShowDot1xAllSummaryResultWithNulls,
    )


ClientAddress = Annotated[str, SchemaDoc("Supplicant MAC address.")]


class ClientStatus(TypedDict, total=False):
    """PAE role and authorization status."""

    pae: str
    status: str


class Dot1xInterface(ClientStatus, total=False):
    """Interface status or individual client rows."""

    clients: dict[ClientAddress, ClientStatus]


class ShowDot1xAllSummaryResult(TypedDict):
    """Port and client authorization summary."""

    interfaces: dict[InterfaceName, Dot1xInterface]


def _row(line: str) -> tuple[str, str, str, str]:
    # The right-aligned columns move with the port width. Identify the
    # address (or its placeholder) before reading the optional status.
    match = re.fullmatch(
        r"(\S+)\s+(?:(not set|[^\s:.]+)\s+)?"
        r"([\w.:-]+[:.][\w.:-]+|none|n/a|--?|unknown|not set)(?:\s+(.+))?",
        line,
        re.I,
    )
    if match:
        port, pae, client, status = match.groups("")
        return port, pae, client, status
    if match := re.fullmatch(r"(\S+)\s+(\S+)\s{15,}(.+)", line):
        return match[1], match[2], "", match[3]
    raise ValueError(f"Invalid dot1x summary: {line}")


@register(OS.CISCO_NXOS, "show dot1x all summary")
class ShowDot1xAllSummaryParser(
    BaseParser[ShowDot1xAllSummaryResult, "ShowDot1xAllSummaryResultWithNulls"]
):
    """Parse 'show dot1x all summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.AAA, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowDot1xAllSummaryResult:
        """Read the CLI output."""
        interfaces: dict[str, Dot1xInterface] = {}
        clientless: set[str] = set()
        for line in table_lines(output, "show dot1x all summary"):
            if " ".join(line.split()) == "Interface PAE Client Status":
                continue
            port, pae, client, status = _row(line)
            name = interface_name(port, line)
            entry = interfaces.setdefault(name, {})
            fields: dict[str, object] = {}
            add_field(fields, ClientStatus, "pae", pae, line)
            add_field(fields, ClientStatus, "status", status, line)
            if placeholder(client):
                if name in clientless:
                    raise ValueError(f"Duplicate port status: {line}")
                clientless.add(name)
                entry.update(cast(Dot1xInterface, fields))
            else:
                insert(
                    entry.setdefault("clients", {}),
                    client,
                    cast(ClientStatus, fields),
                    line,
                )
        if not interfaces:
            raise ValueError("No dot1x interfaces")
        return {"interfaces": interfaces}
