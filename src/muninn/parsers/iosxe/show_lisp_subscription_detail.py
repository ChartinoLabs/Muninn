"""Parse IOS-XE LISP subscription detail output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VlanId, VrfName
from muninn.tags import ParserTag

from ._fields import add, blocks, is_placeholder
from ._lisp_reports import (
    AF,
    EID_HEADER,
    IP_EID,
    NAME,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    TABLE,
    TABLE_DOC,
    EntryCount,
    entry_count,
    heading,
    lines,
    match_row,
)
from ._lisp_tables import Eid, InstanceId, MapServer, RouterId
from ._security import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_subscription_detail import (
        ShowLispSubscriptionDetailResultWithNulls,
    )


class ServerState(TypedDict, total=False):
    """Map-server subscription state."""

    state: str


class Subscription(TypedDict, total=False):
    """Subscription source, timers, and server states."""

    uptime: str
    last_change: str
    sources: list[str]
    map_servers: dict[MapServer, ServerState]


class SubscriptionTable(EntryCount):
    """Reported total and matching EIDs."""

    prefixes: dict[Eid, Subscription]


class Instance(TypedDict, total=False):
    """Subscriptions by VLAN or VRF when an EID table is printed."""

    vlans: dict[VlanId, SubscriptionTable]
    vrfs: dict[VrfName, SubscriptionTable]
    subscriptions: SubscriptionTable


class ShowLispSubscriptionDetailResult(TypedDict):
    """Subscriptions by LISP router and IID."""

    routers: dict[RouterId, dict[InstanceId, Instance]]


_PREFIX = r"(\S+), Uptime: (.+?), Last-change: (.+)"


def _subscription(prefix: re.Match[str], rows: list[str]) -> Subscription:
    entry = Subscription()
    if not is_placeholder(prefix[2]):
        entry["uptime"] = prefix[2]
    if not is_placeholder(prefix[3]):
        entry["last_change"] = prefix[3]
    if rows and rows[0].startswith("Source:"):
        source = match_row(r"Source:\s+(.+)", rows.pop(0))[1]
        if not is_placeholder(source):
            entry["sources"] = source.split(",")
    if rows:
        heading(rows, "Map-server State")
        servers = entry["map_servers"] = {}
        for line in rows:
            address, state = match_row(rf"({IP_ADDRESS})(?:\s+(.+))?", line).groups()
            info = ServerState()
            if state and not is_placeholder(state):
                info["state"] = state
            add(servers, address, info, line)
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {SERVICE} subscription (?:detail|(?P<eid_prefix>{NAME}))",
    doc_template=f"{SCOPED_DOC} <service> subscription {{detail | <eid-prefix>}}",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {AF} subscription (?:detail|(?P<eid_prefix>{NAME}))",
    doc_template=f"{TABLE_DOC} <address-family> subscription {{detail | <eid-prefix>}}",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} ethernet subscription address-resolution (?:detail|(?P<eid>{IP_EID}))",
    doc_template=f"{SCOPED_DOC} ethernet subscription address-resolution "
    f"{{detail | <eid>}}",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} ethernet subscription address-resolution (?:detail|(?P<eid>{IP_EID}))",
    doc_template=f"{TABLE_DOC} ethernet subscription address-resolution "
    f"{{detail | <eid>}}",
)
class ShowLispSubscriptionDetailParser(
    BaseParser[
        ShowLispSubscriptionDetailResult, "ShowLispSubscriptionDetailResultWithNulls"
    ]
):
    """Parse LISP subscription detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSubscriptionDetailResult:
        """Use the EID table and entry count printed in the header."""
        result = ShowLispSubscriptionDetailResult(routers={})
        for title, rows in blocks(lines(output), EID_HEADER):
            router, table, iid, count = title.groups()
            subscriptions = SubscriptionTable(
                prefixes={}, **entry_count(count, title[0], rows)
            )
            for prefix, body in blocks(rows, _PREFIX):
                add(
                    subscriptions["prefixes"],
                    prefix[1],
                    _subscription(prefix, body),
                    prefix[0],
                )
            instance = (
                result["routers"].setdefault(router, {}).setdefault(iid, Instance())
            )
            if table.startswith("vrf "):
                add(instance.setdefault("vrfs", {}), table[4:], subscriptions, title[0])
            elif table.startswith("Vlan "):
                add(
                    instance.setdefault("vlans", {}), table[5:], subscriptions, title[0]
                )
            elif "subscriptions" in instance:
                raise ValueError(f"Duplicate entry: {title[0]}")
            else:
                instance["subscriptions"] = subscriptions
        return result
