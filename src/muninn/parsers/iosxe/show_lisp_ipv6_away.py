"""Parse IOS-XE LISP IPv6 away output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.parsers.iosxe._lisp_eid import (
    FILTER,
    INSTANCE,
    INSTANCE_DOC,
    TABLE_SCOPE,
    InstanceId,
    RouterId,
    match_row,
    prefix_rows,
    scoped,
    values,
)
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_away import ShowLispIpv6AwayResultWithNulls


class AwayEntry(TypedDict):
    """Columns reported for one EID prefix."""

    producer: NotRequired[str]
    created: NotRequired[str]


class PrefixTable(TypedDict):
    """Entry count and IPv6 away rows."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, AwayEntry]


class ShowLispIpv6AwayResult(TypedDict):
    """LISP IPv6 away tables."""

    routers: dict[RouterId, dict[InstanceId, dict[VrfName, PrefixTable]]]


_HEADER = rf"LISP Away Table for {TABLE_SCOPE}"
_COLUMNS = "Prefix Producer Created"
_ROW = r"(?P<producer>.+?) (?P<created>\S+)"


@register(
    OS.CISCO_IOSXE,
    INSTANCE + " ipv6 away" + FILTER,
    doc_template=INSTANCE_DOC + " ipv6 away [<eid>]",
)
class ShowLispIpv6AwayParser(
    BaseParser[ShowLispIpv6AwayResult, "ShowLispIpv6AwayResultWithNulls"]
):
    """Read LISP IPv6 away reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6AwayResult:
        """Group the reported prefixes by LISP router, instance ID, and VRF."""
        routers: dict[str, dict[str, dict[VrfName, PrefixTable]]] = {}
        for header, rows in scoped(output, _HEADER):
            if not rows:
                raise ValueError(f"Missing entry count: {header[0]}")
            count = counter_value(match_row(r"Entries: (.+)", rows[0])[1], rows[0])
            rows = rows[1:]
            entry = PrefixTable(prefixes={})
            if count is not None:
                entry["entries"] = count
            for row in prefix_rows(rows, _COLUMNS, count, _ROW):
                data = cast(AwayEntry, values(row))
                add(entry["prefixes"], row[1], data, row[0])
            instances = routers.setdefault(header["router"], {})
            vrfs = instances.setdefault(header["iid"], {})
            add(vrfs, header["vrf"], entry, header[0])
        return {"routers": routers}
