"""Parse IOS-XE LISP subscription output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import (
    VlanId,
    VrfName,
)
from muninn.tags import ParserTag

from ._fields import CELL, add, blocks
from ._lisp_reports import (
    AGE,
    EID_HEADER,
    IP_AF,
    IP_PREFIX,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    TABLE,
    TABLE_DOC,
    EntryCount,
    entry_count,
    lines,
    match_row,
    present,
    table,
)
from ._lisp_tables import Eid, InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_subscription import (
        ShowLispSubscriptionResultWithNulls,
    )


class Subscription(TypedDict, total=False):
    """One EID subscription."""

    sources: list[str]
    created: str
    last_update: str


class SubscriptionTable(EntryCount):
    """Reported total and matching EIDs."""

    prefixes: dict[Eid, Subscription]


class Instance(TypedDict, total=False):
    """Subscriptions with a VRF EID table or without an EID table."""

    vlans: dict[VlanId, SubscriptionTable]
    vrfs: dict[VrfName, SubscriptionTable]
    subscriptions: SubscriptionTable


class ShowLispSubscriptionResult(TypedDict):
    """Subscriptions by LISP router and IID."""

    routers: dict[RouterId, dict[InstanceId, Instance]]


def _table(title: re.Match[str], rows: list[str]) -> SubscriptionTable:
    entry = SubscriptionTable(prefixes={}, **entry_count(title[4], title[0], rows))
    prefix = r"\S+" if title[2] == "N/A" else rf"(?:{IP_PREFIX}|{MAC_ADDRESS}/\d+)"
    pattern = rf"({prefix}) ({CELL}) ({AGE}) ({AGE})"
    for row in table(
        rows, "Prefix Source Created Last Update", entry.get("entries"), pattern
    ):
        match = match_row(pattern, row)
        item = Subscription()
        if present(match[2]):
            item["sources"] = match[2].split(",")
        if present(match[3]):
            item["created"] = match[3]
        if present(match[4]):
            item["last_update"] = match[4]
        add(entry["prefixes"], match[1], item, row)
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {SERVICE} subscription",
    doc_template=f"{SCOPED_DOC} <service> subscription",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} subscription",
    doc_template=f"{TABLE_DOC} <address-family> subscription",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vlan (?P<vlan>\d+) ethernet subscription",
    doc_template="show lisp eid-table vlan <vlan> ethernet subscription",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} ethernet subscription address-resolution",
    doc_template=f"{SCOPED_DOC} ethernet subscription address-resolution",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vlan (?P<vlan>\d+) ethernet subscription address-resolution",
    doc_template="show lisp eid-table vlan <vlan> ethernet subscription "
    "address-resolution",
)
class ShowLispSubscriptionParser(
    BaseParser[ShowLispSubscriptionResult, "ShowLispSubscriptionResultWithNulls"]
):
    """Parse LISP subscription reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSubscriptionResult:
        """Use the EID table and entry count printed in the header."""
        result = ShowLispSubscriptionResult(routers={})
        for title, rows in blocks(lines(output), EID_HEADER):
            router, table, iid, count = title.groups()
            subscriptions = _table(title, rows)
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
