"""Parse IOS-XE show fqdn database output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import IP_ADDRESS, PLACEHOLDER, Lines, has_value
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_fqdn_database import ShowFqdnDatabaseResultWithNulls


FqdnName = Annotated[str, SchemaDoc("Cached FQDN or wildcard pattern.")]
IpAddress = Annotated[
    str, SchemaDoc("Cached IP address with any printed prefix length.")
]


class CachedAddress(TypedDict):
    """TTL pair and matched name or count for a cached address."""

    ttl: NotRequired[str]
    matched_fqdn: NotRequired[str | int]


AddressTable = dict[AddressFamily, dict[IpAddress, CachedAddress]]


class ShowFqdnDatabaseResult(TypedDict):
    """Cache grouped by FQDN, or one address table for a filtered query."""

    fqdns: NotRequired[dict[FqdnName, AddressTable]]
    address_families: NotRequired[AddressTable]


_ADDRESS = rf"({IP_ADDRESS}(?:/\d+)?)"
# Type and matched FQDN are 24 columns apart when the TTL is blank.
_ROW = _ADDRESS + rf"\s+(\S+)(?:\s+(\d+/\d+|{PLACEHOLDER})| {{18,}})(?:\s+({CELL}))?"


def _table(lines: Lines) -> AddressTable:
    lines.expect(r"IP Address\s+Type\s+TTL\s+matched FQDN")
    table: AddressTable = {}
    while lines.next_line and not lines.next_line.startswith("FQDN Name:"):
        if wrapped := lines.take(_ADDRESS):
            lines.rows.appendleft(f"{wrapped[0]} {lines.expect('.+')[0]}")
        row = lines.expect(_ROW)
        entry = CachedAddress()
        if row[3] and has_value(row[3]):
            entry["ttl"] = row[3]
        if row[4] and has_value(row[4]):
            entry["matched_fqdn"] = int(row[4]) if row[4].isdecimal() else row[4]
        add(table.setdefault(row[2], {}), row[1], entry, row[0])
    if not table:
        raise ValueError(f"Missing cached addresses: {lines.next_line}")
    return table


@register(OS.CISCO_IOSXE, "show fqdn database")
@register(
    OS.CISCO_IOSXE,
    r"show fqdn database fqdn (?P<fqdn>[^\s|]+)",
    doc_template="show fqdn database fqdn <fqdn>",
)
class ShowFqdnDatabaseParser(
    BaseParser[ShowFqdnDatabaseResult, "ShowFqdnDatabaseResultWithNulls"]
):
    """Parse show fqdn database on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFqdnDatabaseResult:
        """Read the CLI output."""
        lines = Lines(output, r"show fqdn database(?: fqdn \S+)?")
        if lines.take(r"=+ Cached FQDN entries =+"):
            names: dict[str, AddressTable] = {}
            while lines.next_line:
                row = lines.expect(r"FQDN Name:\s+(\S+)")
                add(names, row[1], _table(lines), row[0])
            if not names:
                raise ValueError("Missing cached FQDN entries")
            return ShowFqdnDatabaseResult(fqdns=names)
        table = _table(lines)
        lines.finish()
        return ShowFqdnDatabaseResult(address_families=table)
