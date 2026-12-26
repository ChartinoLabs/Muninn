"""Parse IOS-XE LISP IPv4 publication output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_ipv4 import (
    ADDRESS,
    INSTANCE,
    LOCATOR,
    TABLE,
    Endpoint,
    Instance,
    Router,
    expect,
    present,
    publication_tables,
    table_rows,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_publication import (
        ShowLispIpv4PublicationResultWithNulls,
    )


class Publication(TypedDict, total=False):
    """Publication time and forwarding information."""

    last_published: str
    locator: str
    encap_iid: str


class PublicationTable(TypedDict):
    """EID prefixes and their publishers."""

    entries_total: NotRequired[int]
    prefixes: dict[Prefix, dict[Endpoint, Publication]]


class ShowLispIpv4PublicationResult(TypedDict):
    """Publication tables by process, instance and VRF."""

    routers: dict[Router, dict[Instance, dict[VrfName, PublicationTable]]]


def _table(rows: list[str]) -> PublicationTable:
    total = expect(rf"Entries total ({NUMBER})", rows[0])[1]
    if len(rows) < 3:
        raise ValueError(f"Incomplete publication table: {rows}")
    heading = " ".join(rows[1].split())
    first = heading == "EID Prefix Last Publisher Encap-IID"
    expect(
        r"(?:EID Prefix Last Publisher|Publisher Last EID Prefix Locators?) Encap-IID",
        heading,
    )
    expect("Published", rows[2].strip())
    table = PublicationTable(prefixes={})
    if present(total):
        table["entries_total"] = int(total)
    for line, values in table_rows(rows[1], rows[3:]):
        if first:
            prefix, last, publisher, iid = values
            locator = ""
        else:
            publisher, last, prefix, locator, iid = values
        if not re.fullmatch(IPV4_PREFIX, prefix) or not re.fullmatch(
            ADDRESS, publisher
        ):
            raise ValueError(f"Invalid publication row: {line}")
        entry = Publication()
        if present(last):
            entry["last_published"] = last
        if present(locator):
            entry["locator"] = locator
        if present(iid):
            entry["encap_iid"] = iid
        add(table["prefixes"].setdefault(prefix, {}), publisher, entry, line)
    if table.get("entries_total") != 0 and not table["prefixes"]:
        raise ValueError("Missing publication entries")
    return table


@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} publication",
    doc_template="show lisp eid-table [vrf] <eid-table> ipv4 publication",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} publication",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 publication",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} publication",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 publication",
)
class ShowLispIpv4PublicationParser(
    BaseParser[ShowLispIpv4PublicationResult, "ShowLispIpv4PublicationResultWithNulls"]
):
    """Parse LISP IPv4 publication reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4PublicationResult:
        """Read each reported publication section."""
        result = ShowLispIpv4PublicationResult(routers={})
        for router, iid, vrf, rows in publication_tables(output, aligned=True):
            tables = result["routers"].setdefault(router, {}).setdefault(iid, {})
            add(tables, vrf, _table(rows), rows[0])
        return result
