"""Parse IOS-XE LISP ethernet publication output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._lisp_instances import (
    ADDRESS,
    INSTANCE,
    IP_ADDRESS,
    LOCATOR,
    ROUTER_INSTANCE,
    EidPrefix,
    InstanceId,
    Publisher,
    RouterId,
    read_values,
    sections,
    table_rows,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_publication import (
        ShowLispEthernetPublicationResultWithNulls,
    )


class Publication(TypedDict):
    """Publication of one EID prefix by one publisher."""

    last_published: NotRequired[str]
    locator: NotRequired[str]
    encap_iid: NotRequired[int]


class PublicationTable(TypedDict):
    """Total and publication rows by publisher and prefix."""

    entries_total: NotRequired[int]
    publishers: dict[Publisher, dict[EidPrefix, Publication]]


class ShowLispEthernetPublicationResult(TypedDict):
    """Publication tables with optional router and instance banners."""

    routers: NotRequired[dict[RouterId, dict[InstanceId, PublicationTable]]]
    publication: NotRequired[PublicationTable]


_ROWS = {
    "Publisher Last EID Prefix Locators Encap-IID": (
        rf"(?P<publisher>{IP_ADDRESS})\s+(?P<last_published>{CELL})\s+"
        rf"(?P<prefix>{ADDRESS}/\d+)\s+(?P<locator>{IP_ADDRESS}|{PLACEHOLDER})"
        rf"(?:\s+(?P<encap_iid>{NUMBER}))?"
    ),
    "EID Prefix Last Publisher Encap-IID": (
        rf"(?P<prefix>{ADDRESS}/\d+)\s+(?P<last_published>{CELL})\s+"
        rf"(?P<publisher>{IP_ADDRESS})(?:\s+(?P<encap_iid>{NUMBER}))?"
    ),
}


def _table(lines: list[str]) -> PublicationTable:
    if len(lines) < 4 or lines[0] != "LISP Publication Information":
        raise ValueError(f"Invalid LISP publication heading: {lines[:4]}")
    if not (count := re.fullmatch(rf"Entries total ({NUMBER})", lines[1])):
        raise ValueError(f"Invalid publication count: {lines[1]}")
    pattern = _ROWS.get(" ".join(lines[2].split()))
    if not pattern or lines[3] != "Published":
        raise ValueError(f"Invalid publication columns: {lines[2:4]}")
    table = PublicationTable(publishers={})
    if not is_placeholder(count[1]):
        table["entries_total"] = int(count[1])
    for line in table_rows(lines[2], lines[4:]):
        fields: dict[str, object] = {}
        read_values(fields, line, (pattern,), {"encap_iid"})
        publisher = str(fields.pop("publisher"))
        prefix = str(fields.pop("prefix"))
        entries = table["publishers"].setdefault(publisher, {})
        add(entries, prefix, cast(Publication, fields), line)
    return table


@register(
    OS.CISCO_IOSXE,
    rf"show lisp {ROUTER_INSTANCE} ethernet publication",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ethernet publication",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {LOCATOR} {INSTANCE} ethernet publication",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id"
        " <instance-id> ethernet publication"
    ),
)
class ShowLispEthernetPublicationParser(
    BaseParser[
        ShowLispEthernetPublicationResult, "ShowLispEthernetPublicationResultWithNulls"
    ]
):
    """Parse LISP ethernet publication reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispEthernetPublicationResult:
        """Read both publisher-first and prefix-first tables."""
        result = ShowLispEthernetPublicationResult()
        for router, iid, lines in sections(output):
            if router and iid:
                instances = result.setdefault("routers", {}).setdefault(router, {})
                add(instances, iid, _table(lines), f"router {router} IID {iid}")
            elif router:
                raise ValueError(f"Missing publication instance for router {router}")
            else:
                result["publication"] = _table(lines)
        return result
