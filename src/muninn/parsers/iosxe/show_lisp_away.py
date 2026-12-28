"""Parse IOS-XE LISP away output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

from ._cef import IPV6_LOOKUP, LOOKUP
from ._fields import CELL, add, counter_value
from ._lisp_reports import (
    IP_AF,
    IP_EID,
    IP_PREFIX,
    SCOPE_NAME,
    SCOPED,
    SCOPED_DOC,
    match_row,
    table,
    tables,
    values,
)
from ._lisp_tables import InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_away import ShowLispAwayResultWithNulls


class AwayEntry(TypedDict):
    """Columns reported for one EID prefix."""

    producer: NotRequired[str]
    created: NotRequired[str]


class PrefixTable(TypedDict):
    """Entry count and IP away rows."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, AwayEntry]


class ShowLispAwayResult(TypedDict):
    """LISP IP away tables."""

    routers: dict[RouterId, dict[InstanceId, dict[VrfName, PrefixTable]]]


_HEADER = (
    r"LISP Away Table for router lisp (?P<router>\d+) \((?P<vrf>[^)]+)\) IID "
    r"(?P<iid>\d+)"
)
_COLUMNS = "Prefix Producer Created"
_ROW = rf"({IP_PREFIX}) (?P<producer>{CELL}) (?P<created>\S+)"
_EID_TABLE = rf"show lisp eid-table (?:default|vrf (?P<vrf>{SCOPE_NAME}))"


@register(
    OS.CISCO_IOSXE,
    rf"{_EID_TABLE} ipv4 away(?: (?P<eid>{LOOKUP}))?",
    doc_template="show lisp eid-table {default | vrf <vrf>} ipv4 away [<eid>]",
)
@register(
    OS.CISCO_IOSXE,
    rf"{_EID_TABLE} ipv6 away(?: (?P<eid>{IPV6_LOOKUP}))?",
    doc_template="show lisp eid-table {default | vrf <vrf>} ipv6 away [<eid>]",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {IP_AF} away(?: (?P<eid>{IP_EID}))?",
    doc_template=f"{SCOPED_DOC} <address-family> away [<eid>]",
)
class ShowLispAwayParser(BaseParser[ShowLispAwayResult, "ShowLispAwayResultWithNulls"]):
    """Parse LISP away reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispAwayResult:
        """Group the reported prefixes by LISP router, instance ID, and VRF."""
        routers: dict[str, dict[str, dict[VrfName, PrefixTable]]] = {}
        for header, rows in tables(output, _HEADER):
            if not rows:
                raise ValueError(f"Missing entry count: {header[0]}")
            count = counter_value(match_row(r"Entries: (.+)", rows[0])[1], rows[0])
            rows = rows[1:]
            entry = PrefixTable(prefixes={})
            if count is not None:
                entry["entries"] = count
            for line in table(rows, _COLUMNS, count, _ROW):
                row = match_row(_ROW, line)
                data = cast(AwayEntry, values(row))
                add(entry["prefixes"], row[1], data, row[0])
            instances = routers.setdefault(header["router"], {})
            vrfs = instances.setdefault(header["iid"], {})
            add(vrfs, header["vrf"], entry, header[0])
        return {"routers": routers}
