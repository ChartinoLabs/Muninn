"""Parse IOS-XE LISP Ethernet subscription tables."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._lisp_instance import (
    EID,
    LOCATOR,
    ROUTER,
    VLAN,
    EidPrefix,
    InstanceId,
    RouterId,
    values,
)
from muninn.parsers.iosxe._lisp_subscription import sources, subscriptions
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_subscription import (
        LispEthernetSubscriptionResultWithNulls,
    )


class Subscription(TypedDict):
    """Sources and timers for an EID subscription."""

    sources: NotRequired[list[str]]
    created: NotRequired[str]
    last_update: NotRequired[str]


class SubscriptionTable(TypedDict):
    """Subscriptions for one EID table."""

    eid_table: NotRequired[str]
    entries: NotRequired[int]
    prefixes: dict[EidPrefix, Subscription]


class LispEthernetSubscriptionResult(TypedDict):
    """Subscriptions by router and instance."""

    routers: dict[RouterId, dict[InstanceId, SubscriptionTable]]


_ROW = re.compile(rf"({EID})\s+({CELL})\s+({CELL})\s+({CELL})")


@register(
    OS.CISCO_IOSXE,
    rf"{VLAN} ethernet subscription(?: address-resolution)?",
    doc_template=(
        "show lisp eid-table vlan <vlan> ethernet subscription [address-resolution]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} ethernet subscription(?: address-resolution)?",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id <instance-id>"
        " ethernet subscription [address-resolution]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ethernet subscription(?: address-resolution)?",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet subscription [address-resolution]"
    ),
)
class ShowLispEthernetSubscriptionParser(
    BaseParser[
        LispEthernetSubscriptionResult, "LispEthernetSubscriptionResultWithNulls"
    ]
):
    """Parse LISP Ethernet subscription tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispEthernetSubscriptionResult:
        """Read Ethernet subscription tables."""
        result = LispEthernetSubscriptionResult(routers={})
        for router, iid, fields, rows in subscriptions(
            output,
            server=False,
            columns="Prefix Source Created Last Update",
            pattern=_ROW,
        ):
            table = cast(SubscriptionTable, fields)
            result["routers"].setdefault(router, {})[iid] = table
            for row in rows:
                if not (m := _ROW.fullmatch(row)):
                    raise ValueError(f"Invalid subscription: {row}")
                entry = cast(Subscription, values(created=m[3], last_update=m[4]))
                if reported := sources(m[2]):
                    entry["sources"] = reported
                add(table["prefixes"], m[1], entry, row)
        return result
