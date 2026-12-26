"""Parse Junos 'show interfaces terse' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_tables import (
    InterfaceStatus,
    insert,
    interface_name,
    interface_rows,
    lines_for,
    status,
    status_columns,
)
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_interfaces_terse import (
        ShowInterfacesTerseResultWithNulls,
    )


LocalAddress = Annotated[
    str, SchemaDoc("Local address or prefix before the remote arrow.")
]


class AddressEntry(TypedDict):
    """A local address or prefix with its optional remote destination."""

    local_address: str
    remote_address: NotRequired[str]


class ProtocolEntry(TypedDict):
    """Addresses reported for one protocol, including point-to-point peers."""

    addresses: NotRequired[dict[LocalAddress, AddressEntry]]


class TerseInterface(InterfaceStatus):
    """Status and protocol families for a physical or logical interface."""

    protocols: NotRequired[dict[AddressFamily, ProtocolEntry]]


class ShowInterfacesTerseResult(TypedDict):
    """Interface status by printed name."""

    interfaces: dict[InterfaceName, TerseInterface]


def _address(entry: ProtocolEntry, text: str, line: str) -> None:
    match = re.fullmatch(r"(\S+)(?:\s+-->\s+(\S+))?", text)
    if not match or match[1] == "-->":
        raise ValueError(f"Invalid address: {line}")
    if not populated(match[1]) and populated(match[2]):
        raise ValueError(f"Missing local address: {line}")
    if populated(match[1]):
        address = AddressEntry(local_address=match[1])
        if populated(match[2]):
            address["remote_address"] = match[2]
        insert(entry.setdefault("addresses", {}), match[1], address, line)


def _protocol(entry: TerseInterface, text: str, line: str) -> ProtocolEntry | None:
    name, *values = text.split(maxsplit=1)
    if not populated(name):
        if values:
            raise ValueError(f"Missing protocol: {line}")
        return None
    protocol = ProtocolEntry()
    insert(entry.setdefault("protocols", {}), name, protocol, line)
    if values:
        _address(protocol, values[0], line)
    return protocol


def _read_rows(rows: list[str], heading: str) -> dict[str, TerseInterface]:
    interfaces: dict[str, TerseInterface] = {}
    entry = protocol = None
    # The filtered output omits the heading. Align continuations to the
    # protocol and local columns of the first interface with an address.
    start = len(rows[0]) - len(rows[0].lstrip())
    proto_column = heading.index("Proto") if heading else None
    local_column = heading.index("Local") if heading else None
    for raw in interface_rows(rows):
        column = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if column == start:
            parts = status_columns(line, heading.strip())
            entry = TerseInterface(**status(parts[1], parts[2]))
            insert(interfaces, interface_name(parts[0]), entry, line)
            protocol = None
            if len(parts) > 3:
                protocol = _protocol(entry, parts[3], line)
                if proto_column is None:
                    proto_column = raw.rindex(parts[3])
                    if values := parts[3].split(maxsplit=1)[1:]:
                        local_column = raw.rindex(values[0])
        elif (
            protocol is not None and local_column is not None and column >= local_column
        ):
            _address(protocol, line, line)
        elif entry is not None and proto_column is not None and column >= proto_column:
            protocol = _protocol(entry, line, line)
        else:
            raise ValueError(f"Invalid terse continuation: {line}")
    return interfaces


@register(
    OS.JUNIPER_JUNOS,
    r"show interfaces (?P<interface>[a-zA-Z][\w./:-]*) terse",
    doc_template="show interfaces <interface> terse",
)
@register(OS.JUNIPER_JUNOS, "show interfaces terse")
class ShowInterfacesTerseParser(
    BaseParser[ShowInterfacesTerseResult, "ShowInterfacesTerseResultWithNulls"]
):
    """Read show interfaces terse on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesTerseResult:
        """Read both the full table and the headerless single-unit format."""
        rows = lines_for(output, r"show interfaces(?: \S+)? terse")
        heading = ""
        if (
            rows
            and " ".join(rows[0].split()) == "Interface Admin Link Proto Local Remote"
        ):
            heading = rows.pop(0)
        if not rows:
            raise ValueError("No terse interface rows")
        return {"interfaces": _read_rows(rows, heading)}
