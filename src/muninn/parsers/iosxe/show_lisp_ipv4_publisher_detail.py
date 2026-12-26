"""Parse IOS-XE LISP IPv4 publisher detail output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._lisp_ipv4 import (
    EID_TABLE,
    INSTANCE,
    LOCATOR,
    Instance,
    Locator,
    PublishedLocator,
    Router,
    attributes,
    expect,
    present,
    published_locators,
    reports,
    split_at,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_publisher_detail import (
        ShowLispIpv4PublisherDetailResultWithNulls,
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

    vrfs: dict[VrfName, PublisherTable]
    publisher_not_found: str


class ShowLispIpv4PublisherDetailResult(TypedDict, total=False):
    """Publisher details by process when printed, instance and VRF."""

    routers: dict[Router, dict[Instance, PublisherInstance]]
    instances: dict[Instance, PublisherInstance]


def _table(rows: list[str]) -> PublisherTable:
    pattern = (
        r"Publisher state: (?P<publisher_state>.+), "
        rf"Publisher epoch (?P<publisher_epoch>{NUMBER}), "
        rf"Entries total (?P<entries_total>{NUMBER})"
    )
    table = cast(
        PublisherTable,
        attributes([rows[0]], (pattern,), {"publisher_epoch", "entries_total"}),
    )
    table["prefixes"] = {}
    pattern = rf"({IPV4_PREFIX}), Epoch: ({NUMBER}), Last Published: (\S+)"
    for row, details in blocks(rows[1:], pattern):
        fields, locators = split_at(details, "Locator ")
        entry = cast(
            PublisherEntry,
            attributes(fields, (r"TTL: (?P<ttl>\S+), State (?P<state>.+)",), set()),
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


@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vrf ipv4 publisher (?P<publisher>[^\s|]+)",
    doc_template="show lisp eid-table vrf ipv4 publisher <publisher>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table (?:vrf )?(?P<eid_table>(?!vrf )[^\s|]+) ipv4 publisher "
    r"(?P<publisher>[^\s|]+)",
    doc_template="show lisp eid-table [vrf] <eid-table> ipv4 publisher <publisher>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} publisher (?P<publisher>[^\s|]+)",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 publisher <publisher>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} publisher (?P<publisher>[^\s|]+)",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 publisher "
    "<publisher>",
)
class ShowLispIpv4PublisherDetailParser(
    BaseParser[
        ShowLispIpv4PublisherDetailResult, "ShowLispIpv4PublisherDetailResultWithNulls"
    ]
):
    """Parse LISP IPv4 publisher detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4PublisherDetailResult:
        """Read each reported publisher detail section."""
        result = ShowLispIpv4PublisherDetailResult()
        for router, iid, rows in reports(output):
            instances = (
                result.setdefault("routers", {}).setdefault(router, {})
                if router
                else result.setdefault("instances", {})
            )
            if iid and (
                missing := re.fullmatch(r"% Publisher (\S+) not found\.", rows[0])
            ):
                if len(rows) > 1:
                    raise ValueError(f"Unexpected publisher row: {rows[1]}")
                add(
                    instances,
                    iid,
                    PublisherInstance(publisher_not_found=missing[1]),
                    rows[0],
                )
                continue
            header = expect(rf"LISP ETR IPv4 Publisher Table for {EID_TABLE}", rows[0])
            if len(rows) < 2:
                raise ValueError(f"Missing publisher status: {rows[0]}")
            entry = instances.setdefault(header[2], {})
            add(entry.setdefault("vrfs", {}), header[1], _table(rows[1:]), rows[0])
        return result
