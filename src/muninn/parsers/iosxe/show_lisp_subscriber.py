"""Parse IOS-XE LISP subscriber output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
)
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import CELL, add
from ._lisp_reports import (
    ENDPOINT,
    IP_AF,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    TABLE,
    TABLE_DOC,
    Endpoint,
    heading,
    match_row,
    optional_count,
    present,
    sections,
    table,
)
from ._lisp_tables import InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_subscriber import (
        ShowLispSubscriberResultWithNulls,
    )


class Subscriber(TypedDict):
    """Subscription type and optional affinity IDs for an endpoint."""

    type: NotRequired[str]
    index: NotRequired[int]
    affinity_ids: NotRequired[list[int]]


class SubscriberTable(TypedDict):
    """Subscriber counts and any disabled EID address families."""

    entries_total: NotRequired[int]
    subscribers: NotRequired[dict[Endpoint, Subscriber]]
    eid_table_enabled: NotRequired[dict[AddressFamily, bool]]


class ShowLispSubscriberResult(TypedDict):
    """Subscriber table with optional router and instance banners."""

    entries_total: NotRequired[int]
    subscribers: NotRequired[dict[Endpoint, Subscriber]]
    routers: NotRequired[dict[RouterId, dict[InstanceId, SubscriberTable]]]


def _subscribers(rows: list[str]) -> SubscriberTable:
    heading(rows, "LISP Subscriber Information")
    total = optional_count(rows, "Entries total")
    result = SubscriberTable(subscribers={})
    if total is not None:
        result["entries_total"] = total
    if not rows and total == 0:
        return result
    header = rows[0] if rows else ""
    labels = " ".join(header.split())
    match_row("Subscriber Type(?: Affinity-ID(?: Index)?)?", labels)
    pattern = rf"({ENDPOINT}) ({CELL})"
    if "Affinity-ID" in labels:
        pattern += rf" ({NUMBER}(?: *, *{NUMBER})*)"
    if "Index" in labels:
        pattern += rf" ({NUMBER})"
    for line in table(rows, labels, total, pattern):
        match = match_row(pattern, line)
        entry = Subscriber()
        if present(match[2]):
            entry["type"] = match[2]
        if "Affinity-ID" in labels:
            ids = [int(v) for v in re.split(r" *, *", match[3]) if v.isdecimal()]
            if ids:
                entry["affinity_ids"] = ids
        if "Index" in labels and present(match[4]):
            entry["index"] = int(match[4])
        add(result["subscribers"], match[1], entry, line)
    return result


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {SERVICE} subscriber",
    doc_template=f"{SCOPED_DOC} <service> subscriber",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} subscriber",
    doc_template=f"{TABLE_DOC} <address-family> subscriber",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vlan (?P<vlan>\d+) ethernet subscriber",
    doc_template="show lisp eid-table vlan <vlan> ethernet subscriber",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} ethernet subscriber address-resolution",
    doc_template=f"{SCOPED_DOC} ethernet subscriber address-resolution",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vlan (?P<vlan>\d+) ethernet subscriber address-resolution",
    doc_template="show lisp eid-table vlan <vlan> ethernet subscriber "
    "address-resolution",
)
class ShowLispSubscriberParser(
    BaseParser[ShowLispSubscriberResult, "ShowLispSubscriberResultWithNulls"]
):
    """Parse LISP subscriber reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSubscriberResult:
        """Retain separate subscriber tables and MAC notices in wildcard replies."""
        routers: dict[str, dict[str, SubscriberTable]] = {}
        for router, iid, rows in sections(output):
            if router is None:
                return cast(ShowLispSubscriberResult, _subscribers(rows))
            if iid is None:
                raise ValueError(f"Missing subscriber instance ID for router {router}")
            entry = routers.setdefault(router, {}).setdefault(iid, SubscriberTable())
            if rows and (
                match := re.fullmatch(r"% EID table not enabled for (\S+)\.", rows[0])
            ):
                if len(rows) > 1:
                    raise ValueError(f"Unexpected subscriber row: {rows[1]}")
                add(entry.setdefault("eid_table_enabled", {}), match[1], False, rows[0])
            elif "subscribers" in entry:
                raise ValueError(f"Duplicate subscriber table: {router} IID {iid}")
            else:
                entry.update(_subscribers(rows))
        return {"routers": routers}
