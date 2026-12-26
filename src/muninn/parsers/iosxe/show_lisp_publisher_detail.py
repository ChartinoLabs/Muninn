"""Parse IOS-XE LISP publisher detail output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    Prefix,
    VrfName,
)
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import add, blocks
from ._lisp_publication import PublishedLocator, detail_rows, published_locators
from ._lisp_reports import (
    IP_AF,
    IP_PREFIX,
    SCOPED,
    SCOPED_DOC,
    TABLE,
    TABLE_DOC,
    check_scope,
    fields,
    match_row,
    present,
    sections,
    split_at,
)
from ._lisp_tables import InstanceId, Locator, RouterId
from ._security import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_publisher_detail import (
        ShowLispPublisherDetailResultWithNulls,
    )


class PublisherEntry(TypedDict, total=False):
    """Epoch, publication time, validity and locators for an EID."""

    epoch: int
    last_published: str
    ttl: str
    state: str
    locators: dict[Locator, PublishedLocator]


class PublisherTable(TypedDict):
    """Publisher status and advertised prefixes."""

    publisher_state: NotRequired[str]
    publisher_epoch: NotRequired[int]
    entries_total: NotRequired[int]
    prefixes: dict[Prefix, PublisherEntry]


class PublisherInstance(TypedDict, total=False):
    """One table or a missing publisher in a wildcard report."""

    vrfs: dict[VrfName, dict[AddressFamily, PublisherTable]]
    publisher_not_found: str


class ShowLispPublisherDetailResult(TypedDict, total=False):
    """Publisher details by process when printed, instance and VRF."""

    routers: dict[RouterId, dict[InstanceId, PublisherInstance]]
    instances: dict[InstanceId, PublisherInstance]


def _table(rows: list[str]) -> PublisherTable:
    pattern = (
        r"Publisher state: (?P<publisher_state>.+), "
        rf"Publisher epoch (?P<publisher_epoch>{NUMBER}), "
        rf"Entries total (?P<entries_total>{NUMBER})"
    )
    table = cast(
        PublisherTable,
        fields([rows[0]], (pattern,), numbers=("publisher_epoch", "entries_total")),
    )
    table["prefixes"] = {}
    pattern = rf"({IP_PREFIX}), Epoch: ({NUMBER}), Last Published: (\S+)"
    for row, details in blocks(rows[1:], pattern):
        status, locators = split_at(details, "Locator ")
        entry = cast(
            PublisherEntry,
            fields(status, (r"TTL: (?P<ttl>\S+), State (?P<state>.+)",)),
        )
        if present(row[2]):
            entry["epoch"] = int(row[2])
        if present(row[3]):
            entry["last_published"] = row[3]
        if locators:
            entry["locators"] = published_locators(locators)
        add(table["prefixes"], row[1], entry, row[0])
    if table.get("entries_total") != 0 and not table["prefixes"]:
        raise ValueError("Missing publisher entries")
    return table


_HEADER = (
    r"LISP ETR (\S+) Publisher Table for (?:LISP (\d+) )?"
    r"EID-table vrf (\S+) \(IID (\d+)\)"
)


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {IP_AF} publisher (?P<publisher>{IP_ADDRESS})",
    doc_template=f"{SCOPED_DOC} <address-family> publisher <publisher>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} publisher (?P<publisher>{IP_ADDRESS})",
    doc_template=f"{TABLE_DOC} <address-family> publisher <publisher>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp eid-table vrf {IP_AF} publisher (?P<publisher>{IP_ADDRESS})",
    doc_template="show lisp eid-table vrf <address-family> publisher <publisher>",
)
class ShowLispPublisherDetailParser(
    BaseParser[ShowLispPublisherDetailResult, "ShowLispPublisherDetailResultWithNulls"]
):
    """Parse LISP publisher detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispPublisherDetailResult:
        """Keep each address family and publisher miss in the printed scope."""
        result = ShowLispPublisherDetailResult()
        for router, iid, rows in sections(output, _HEADER):
            if not rows:
                raise ValueError(f"Missing publisher status for {iid}")
            if (
                iid
                and router
                and (missing := re.fullmatch(r"% Publisher (\S+) not found\.", rows[0]))
            ):
                if len(rows) > 1:
                    raise ValueError(f"Unexpected publisher row: {rows[1]}")
                instances = result.setdefault("routers", {}).setdefault(router, {})
                add(
                    instances,
                    iid,
                    PublisherInstance(publisher_not_found=missing[1]),
                    rows[0],
                )
                continue
            header = match_row(_HEADER, rows[0])
            if len(rows) < 2:
                raise ValueError(f"Missing publisher status: {rows[0]}")
            check_scope(router, iid, header[2], header[4], rows[0])
            if process := router or header[2]:
                instances = result.setdefault("routers", {}).setdefault(process, {})
            else:
                instances = result.setdefault("instances", {})
            vrfs = instances.setdefault(header[4], {}).setdefault("vrfs", {})
            add(
                vrfs.setdefault(header[3], {}),
                header[1],
                _table(list(detail_rows(rows[1:]))),
                rows[0],
            )
        return result
