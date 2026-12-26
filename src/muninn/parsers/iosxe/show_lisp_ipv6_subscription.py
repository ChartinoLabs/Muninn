"""Parse IOS-XE LISP EID subscriptions."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import CELL, add, counter_value
from muninn.parsers.iosxe._lisp_eid import (
    IP_PREFIX,
    SCOPED,
    SCOPED_DOC,
    TABLE,
    TABLE_DOC,
    InstanceId,
    RouterId,
    present,
    table,
    tables,
)
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_subscription import (
        ShowLispIpv6SubscriptionResultWithNulls,
    )


class Subscription(TypedDict, total=False):
    """One EID subscription."""

    sources: list[str]
    created: str
    last_update: str


class SubscriptionTable(TypedDict):
    """Reported entry count and subscription rows."""

    entries: NotRequired[int]
    subscriptions: dict[Prefix, Subscription]


class ShowLispIpv6SubscriptionResult(TypedDict):
    """Subscription tables by LISP router, VRF, and instance."""

    routers: dict[RouterId, dict[VrfName, dict[InstanceId, SubscriptionTable]]]


_HEADER = (
    r"LISP EID Subscriptions for LISP (?P<router>\d+) EID-table vrf (\S+) "
    rf"\(IID (?P<iid>\d+)\), ({NUMBER}) entries"
)
_COLUMNS = "Prefix Source Created Last Update"
_ROW = re.compile(rf"({IP_PREFIX}) ({CELL}) ({CELL}) ({CELL})")


def _subscription(row: str) -> tuple[str, Subscription]:
    match = _ROW.fullmatch(row)
    if not match:
        raise ValueError(f"Invalid subscription: {row}")
    entry = Subscription()
    if present(match[2]):
        entry["sources"] = match[2].split(",")
    if present(match[3]):
        entry["created"] = match[3]
    if present(match[4]):
        entry["last_update"] = match[4]
    return match[1], entry


@register(
    OS.CISCO_IOSXE,
    TABLE + r" ipv6 subscription",
    doc_template=TABLE_DOC + " ipv6 subscription",
)
@register(
    OS.CISCO_IOSXE,
    SCOPED + r" ipv6 subscription",
    doc_template=SCOPED_DOC + " ipv6 subscription",
)
class ShowLispIpv6SubscriptionParser(
    BaseParser[
        ShowLispIpv6SubscriptionResult, "ShowLispIpv6SubscriptionResultWithNulls"
    ]
):
    """Parse LISP EID subscriptions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6SubscriptionResult:
        """Preserve an explicit zero-entry table."""
        result = ShowLispIpv6SubscriptionResult(routers={})
        for header, rows in tables(output, _HEADER):
            router, vrf, iid, count = header.groups()
            entry = SubscriptionTable(subscriptions={})
            total = counter_value(count, header[0])
            if total is not None:
                entry["entries"] = total
            for row in table(rows, _COLUMNS, total, _ROW.pattern):
                prefix, subscription = _subscription(row)
                add(entry["subscriptions"], prefix, subscription, row)
            instances = result["routers"].setdefault(router, {}).setdefault(vrf, {})
            add(instances, iid, entry, header[0])
        return result
