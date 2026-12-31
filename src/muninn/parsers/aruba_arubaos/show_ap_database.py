"""Parse ArubaOS 'show ap database' and 'show ap database long' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_arubaos._ap_database import (
    ApAddress,
    ApFields,
    ApName,
    ap_row,
    database,
)
from muninn.parsers.aruba_arubaos._arubaos_fields import insert, interface, ipv4, lines
from muninn.patterns import MAC_ADDRESS_COLON_RE
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_arubaos.show_ap_database import (
        ShowApDatabaseResultWithNulls,
    )


class AccessPoint(ApFields, total=False):
    """AP database entry with optional long-form columns."""

    wired_mac_address: str
    serial_number: str
    port: str
    fqln: str
    outer_ip: str
    user: str


class ShowApDatabaseResult(TypedDict):
    """APs by name and IP address, since the CLI permits duplicate names."""

    aps: dict[ApName, dict[ApAddress, AccessPoint]]


_LONG = ["Wired MAC Address", "Serial #", "Port", "FQLN", "Outer IP", "User"]


def _details(entry: AccessPoint, tail: list[str], row: str) -> None:
    mac, serial, port, fqln, outer, user = tail
    if populated(mac):
        if not MAC_ADDRESS_COLON_RE.fullmatch(mac):
            raise ValueError(f"Invalid wired MAC address: {row}")
        entry["wired_mac_address"] = mac
    if populated(serial):
        entry["serial_number"] = serial
    if populated(port):
        entry["port"] = interface(port)
    if populated(fqln):
        entry["fqln"] = fqln
    if ipv4(outer, row):
        entry["outer_ip"] = outer
    if populated(user):
        entry["user"] = user


@register(OS.ARUBA_ARUBAOS, "show ap database long")
@register(OS.ARUBA_ARUBAOS, "show ap database")
class ShowApDatabaseParser(
    BaseParser[ShowApDatabaseResult, "ShowApDatabaseResultWithNulls"]
):
    """Parse either form of 'show ap database'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApDatabaseResult:
        """Read the extra fields only when the long heading is present."""
        rows_with_header = lines(output, "show ap database", "show ap database long")
        columns, rows = database(rows_with_header, "AP Database")
        if columns and columns != _LONG:
            raise ValueError(f"Unexpected AP database columns: {columns}")
        result = ShowApDatabaseResult(aps={})
        for row in rows:
            name, address, fields, tail = ap_row(row, len(columns), rows_with_header[2])
            entry = AccessPoint(**fields)
            if tail:
                _details(entry, tail, row)
            insert(result["aps"].setdefault(name, {}), address, entry, row)
        return result
