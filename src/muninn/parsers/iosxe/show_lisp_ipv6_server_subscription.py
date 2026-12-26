"""Parse IOS-XE LISP map server EID subscriptions."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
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
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_server_subscription import (
        ShowLispIpv6ServerSubscriptionResultWithNulls,
    )


class Subscription(TypedDict, total=False):
    """One EID subscription."""

    registration: str
    subscribers: int
    created: str
    last_update: str


class SubscriptionTable(TypedDict):
    """Reported entry count and subscription rows."""

    entries: NotRequired[int]
    subscriptions: dict[Prefix, Subscription]


class ShowLispIpv6ServerSubscriptionResult(TypedDict):
    """Subscription tables by LISP router and instance."""

    routers: dict[RouterId, dict[InstanceId, SubscriptionTable]]


_HEADER = (
    "LISP MS EID Subscriptions for LISP "
    rf"(?P<router>\d+) IID (?P<iid>\d+), ({NUMBER}) entries"
)
_COLUMNS = "Prefix Registration Created Last Update Subscribers"
_ROW = re.compile(
    rf"({IP_PREFIX}) ({IP_PREFIX}|{PLACEHOLDER}) ({CELL}) ({CELL}) ({CELL})"
)


def _subscription(row: str) -> tuple[str, Subscription]:
    match = _ROW.fullmatch(row)
    if not match:
        raise ValueError(f"Invalid subscription: {row}")
    entry = Subscription()
    if present(match[2]):
        entry["registration"] = match[2]
    if (count := counter_value(match[5], row)) is not None:
        entry["subscribers"] = count
    if present(match[3]):
        entry["created"] = match[3]
    if present(match[4]):
        entry["last_update"] = match[4]
    return match[1], entry


@register(
    OS.CISCO_IOSXE,
    TABLE + r" ipv6 server subscription",
    doc_template=TABLE_DOC + " ipv6 server subscription",
)
@register(
    OS.CISCO_IOSXE,
    SCOPED + r" ipv6 server subscription",
    doc_template=SCOPED_DOC + " ipv6 server subscription",
)
class ShowLispIpv6ServerSubscriptionParser(
    BaseParser[
        ShowLispIpv6ServerSubscriptionResult,
        "ShowLispIpv6ServerSubscriptionResultWithNulls",
    ]
):
    """Parse LISP map server EID subscriptions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6ServerSubscriptionResult:
        """Preserve an explicit zero-entry table."""
        result = ShowLispIpv6ServerSubscriptionResult(routers={})
        for header, rows in tables(output, _HEADER):
            router, iid, count = header.groups()
            entry = SubscriptionTable(subscriptions={})
            total = counter_value(count, header[0])
            if total is not None:
                entry["entries"] = total
            for row in table(rows, _COLUMNS, total, _ROW.pattern):
                prefix, subscription = _subscription(row)
                add(entry["subscriptions"], prefix, subscription, row)
            instances = result["routers"].setdefault(router, {})
            add(instances, iid, entry, header[0])
        return result
