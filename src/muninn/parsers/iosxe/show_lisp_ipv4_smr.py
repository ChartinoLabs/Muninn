"""Parse IOS-XE LISP IPv4 smr output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.parsers.iosxe._lisp_eid import (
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
    from muninn.nulls.iosxe.show_lisp_ipv4_smr import ShowLispIpv4SmrResultWithNulls


class SmrEntry(TypedDict):
    """Columns reported for one EID prefix."""

    producers: NotRequired[list[str]]


class PrefixTable(TypedDict):
    """Entry count and IPv4 smr rows."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, SmrEntry]


class ShowLispIpv4SmrResult(TypedDict):
    """LISP IPv4 smr tables."""

    routers: dict[RouterId, dict[InstanceId, dict[VrfName, PrefixTable]]]


_HEADER = rf"LISP SMR Table for {TABLE_SCOPE}"
_COLUMNS = "Prefix Producer"
_ROW = r"(?P<producers>.+)"


@register(OS.CISCO_IOSXE, "show lisp instance-id * ipv4 smr")
@register(
    OS.CISCO_IOSXE, INSTANCE + " ipv4 smr", doc_template=INSTANCE_DOC + " ipv4 smr"
)
class ShowLispIpv4SmrParser(
    BaseParser[ShowLispIpv4SmrResult, "ShowLispIpv4SmrResultWithNulls"]
):
    """Read LISP IPv4 smr reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4SmrResult:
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
                data = cast(SmrEntry, values(row, lists=("producers",)))
                add(entry["prefixes"], row[1], data, row[0])
            instances = routers.setdefault(header["router"], {})
            vrfs = instances.setdefault(header["iid"], {})
            add(vrfs, header["vrf"], entry, header[0])
        return {"routers": routers}
