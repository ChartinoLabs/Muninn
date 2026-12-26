"""Parse IOS-XE LISP IPv6 subscribers."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    ENDPOINT,
    SCOPED,
    SCOPED_DOC,
    TABLE,
    TABLE_DOC,
    Endpoint,
    InstanceId,
    RouterId,
    expect,
    optional_count,
    present,
    sections,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_subscriber import (
        ShowLispIpv6SubscriberResultWithNulls,
    )


class Subscriber(TypedDict, total=False):
    """Subscription type of a peer."""

    type: str


class SubscriberTable(TypedDict):
    """Reported total and subscriber types keyed by peer endpoint."""

    entries_total: NotRequired[int]
    subscribers: dict[Endpoint, Subscriber]


class SubscriberInstance(TypedDict, total=False):
    """A wildcard query can also report a disabled EID table for the same IID."""

    table: SubscriberTable
    disabled_eid_table: str


class ShowLispIpv6SubscriberResult(TypedDict, total=False):
    """Single table or wildcard output grouped by router and instance."""

    table: SubscriberTable
    routers: dict[RouterId, dict[InstanceId, SubscriberInstance]]


def _subscribers(rows: list[str]) -> SubscriberTable:
    expect(rows, "LISP Subscriber Information")
    total = optional_count(rows, "Entries total")
    result = SubscriberTable(subscribers={})
    if total is not None:
        result["entries_total"] = total
    pattern = rf"({ENDPOINT}) (\S+)"
    for row in table(rows, "Subscriber Type", total, pattern):
        match = re.fullmatch(pattern, row)
        if not match:
            raise ValueError(f"Invalid subscriber: {row}")
        entry = Subscriber()
        if present(match[2]):
            entry["type"] = match[2]
        add(result["subscribers"], match[1], entry, row)
    return result


@register(
    OS.CISCO_IOSXE,
    TABLE + r" ipv6 subscriber",
    doc_template=TABLE_DOC + " ipv6 subscriber",
)
@register(
    OS.CISCO_IOSXE,
    SCOPED + r" ipv6 subscriber",
    doc_template=SCOPED_DOC + " ipv6 subscriber",
)
class ShowLispIpv6SubscriberParser(
    BaseParser[ShowLispIpv6SubscriberResult, "ShowLispIpv6SubscriberResultWithNulls"]
):
    """Parse LISP IPv6 subscribers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6SubscriberResult:
        """Keep disabled table notices separate from subscriber data."""
        routers: dict[str, dict[str, SubscriberInstance]] = {}
        for router, iid, rows in sections(output):
            if router is None:
                return {"table": _subscribers(rows)}
            if not iid:
                raise ValueError(f"Missing instance ID for router {router}")
            entry = routers.setdefault(router, {}).setdefault(iid, {})
            if (
                rows == ["% EID table not enabled for MAC."]
                and "disabled_eid_table" not in entry
            ):
                entry["disabled_eid_table"] = "MAC"
            elif "table" not in entry:
                entry["table"] = _subscribers(rows)
            else:
                raise ValueError(
                    f"Duplicate subscriber section for {router} {iid}: {rows}"
                )
        return {"routers": routers}
