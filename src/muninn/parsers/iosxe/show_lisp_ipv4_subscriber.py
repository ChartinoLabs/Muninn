"""Parse IOS-XE LISP IPv4 subscriber output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value, is_placeholder
from muninn.parsers.iosxe._lisp_eid import (
    ADDRESS,
    EID,
    EID_DOC,
    INSTANCE,
    INSTANCE_DOC,
    InstanceId,
    RouterId,
    affinity_ids,
    match_row,
    sections,
    table,
)
from muninn.parsers.iosxe.show_lisp_session import PeerEndpoint
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_subscriber import (
        ShowLispIpv4SubscriberResultWithNulls,
    )


class Subscriber(TypedDict):
    """Subscription type and optional affinity IDs for an endpoint."""

    type: NotRequired[str]
    affinity_ids: NotRequired[list[int]]


class SubscriberTable(TypedDict):
    """Subscriber counts and any disabled EID address families."""

    entries_total: NotRequired[int]
    subscribers: NotRequired[dict[PeerEndpoint, Subscriber]]
    eid_table_enabled: NotRequired[dict[AddressFamily, bool]]


class ShowLispIpv4SubscriberResult(TypedDict):
    """Subscriber table with optional router and instance banners."""

    entries_total: NotRequired[int]
    subscribers: NotRequired[dict[PeerEndpoint, Subscriber]]
    routers: NotRequired[dict[RouterId, dict[InstanceId, SubscriberTable]]]


_COLUMNS = "Subscriber Type"


def _subscribers(rows: list[str]) -> SubscriberTable:
    if len(rows) < 2 or rows[0] != "LISP Subscriber Information":
        raise ValueError(f"Invalid subscriber table: {rows[:3]}")
    count = counter_value(match_row(r"Entries total (.+)", rows[1])[1], rows[1])
    pattern = rf"({ADDRESS}) (\S+)"
    heading = _COLUMNS
    if len(rows) > 2 and rows[2] == _COLUMNS + " Affinity-ID":
        heading = rows[2]
        pattern += r" (.+)"
    subscribers: dict[str, Subscriber] = {}
    for line in table(rows[2:], heading, count):
        match = match_row(pattern, line)
        entry = Subscriber()
        if not is_placeholder(match[2]):
            entry["type"] = match[2]
        if heading != _COLUMNS and not is_placeholder(match[3]):
            entry["affinity_ids"] = affinity_ids(match[3], line)
        add(subscribers, match[1], entry, line)
    result = SubscriberTable(subscribers=subscribers)
    if count is not None:
        result["entries_total"] = count
    return result


@register(OS.CISCO_IOSXE, "show lisp instance-id * ipv4 subscriber")
@register(OS.CISCO_IOSXE, "show lisp all instance-id * ipv4 subscriber")
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vlan (?P<vlan_id>\d+) ipv4 subscriber",
    doc_template="show lisp eid-table vlan <vlan-id> ipv4 subscriber",
)
@register(
    OS.CISCO_IOSXE, EID + " ipv4 subscriber", doc_template=EID_DOC + " ipv4 subscriber"
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + " ipv4 subscriber",
    doc_template=INSTANCE_DOC + " ipv4 subscriber",
)
class ShowLispIpv4SubscriberParser(
    BaseParser[ShowLispIpv4SubscriberResult, "ShowLispIpv4SubscriberResultWithNulls"]
):
    """Read LISP IPv4 subscriber reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4SubscriberResult:
        """Retain separate subscriber tables and MAC notices in wildcard replies."""
        routers: dict[str, dict[str, SubscriberTable]] = {}
        for router, iid, rows in sections(output):
            if router is None or iid is None:
                return cast(ShowLispIpv4SubscriberResult, _subscribers(rows))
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
