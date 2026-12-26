"""Parse IOS-XE LISP Ethernet map-server address-resolution subscription details."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, read_fields
from muninn.parsers.iosxe._lisp_instance import (
    EID_TABLE,
    IP,
    LOCATOR,
    PEER,
    ROUTER,
    Endpoint,
    InstanceId,
    RouterId,
)
from muninn.parsers.iosxe._lisp_subscription import subscriptions
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_server_subscription_ar_detail import (
        LispServerSubscriptionDetailResultWithNulls,
    )


class SubscriberDetail(TypedDict):
    """Identifiers supplied for a subscriber endpoint."""

    xtr_id: NotRequired[str]
    subscriber_index: NotRequired[int]


class ServerSubscription(TypedDict):
    """Subscription times, registration, and subscribers for an EID."""

    first_subscribed: NotRequired[str]
    last_subscribed: NotRequired[str]
    registration: NotRequired[str]
    subscribers: NotRequired[dict[Endpoint, SubscriberDetail]]


class ServerDetails(TypedDict):
    """Map-server subscription details in one instance."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, ServerSubscription]


class LispServerSubscriptionDetailResult(TypedDict):
    """EID details by router and instance."""

    routers: dict[RouterId, dict[InstanceId, ServerDetails]]


_FIELDS = {
    "First Subscribed": "first_subscribed",
    "Last Subscribed": "last_subscribed",
    "Registration": "registration",
}


def _subscription(rows: list[str]) -> ServerSubscription:
    start = next(
        (i for i, row in enumerate(rows) if row.startswith("Subscriber ")), len(rows)
    )
    entry = cast(
        ServerSubscription, read_fields(rows[:start], _FIELDS, set(), strict=True)
    )
    for match, body in blocks(rows[start:], rf"Subscriber ({PEER})"):
        fields = read_fields(
            [re.sub(r"^xTR-ID\s+", "xTR-ID: ", line) for line in body],
            {"xTR-ID": "xtr_id", "Subscriber Index": "subscriber_index"},
            {"subscriber_index"},
            strict=True,
        )
        add(
            entry.setdefault("subscribers", {}),
            match[1],
            cast(SubscriberDetail, fields),
            match[0],
        )
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"{EID_TABLE} ethernet server subscription address-resolution"
    rf" (?:detail|(?P<eid>{IP}(?:/\d+)?))",
    doc_template=(
        "show lisp eid-table <eid-table>"
        " ethernet server subscription address-resolution {detail | <eid>}"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} ethernet server subscription address-resolution"
    rf" (?:detail|(?P<eid>{IP}(?:/\d+)?))",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id <instance-id>"
        " ethernet server subscription address-resolution {detail | <eid>}"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ethernet server subscription address-resolution"
    rf" (?:detail|(?P<eid>{IP}(?:/\d+)?))",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet server subscription address-resolution {detail | <eid>}"
    ),
)
class ShowLispServerSubscriptionDetailParser(
    BaseParser[
        LispServerSubscriptionDetailResult,
        "LispServerSubscriptionDetailResultWithNulls",
    ]
):
    """Parse LISP Ethernet map-server address-resolution subscription details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispServerSubscriptionDetailResult:
        """Read Ethernet map-server address-resolution subscription details."""
        result = LispServerSubscriptionDetailResult(routers={})
        for router, iid, fields, rows in subscriptions(output, server=True):
            table = cast(ServerDetails, fields)
            result["routers"].setdefault(router, {})[iid] = table
            for match, body in blocks(rows, rf"Eid Prefix:\s+({IP}/\d+)"):
                add(table["prefixes"], match[1], _subscription(body), match[0])
        return result
