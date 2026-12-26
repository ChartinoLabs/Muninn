"""Parse IOS-XE LISP server subscription detail output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, blocks, read_fields
from ._lisp_reports import (
    AF,
    ENDPOINT,
    IP_EID,
    MS_HEADER,
    NAME,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    TABLE,
    TABLE_DOC,
    EntryCount,
    Subscriber,
    entry_count,
    lines,
)
from ._lisp_tables import Eid, InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_server_subscription_detail import (
        ShowLispServerSubscriptionDetailResultWithNulls,
    )


class SubscriberInfo(TypedDict, total=False):
    """Attributes printed beneath a subscriber endpoint."""

    xtr_id: str
    subscriber_index: int


class Subscription(TypedDict, total=False):
    """Subscription timers and optional registration and subscribers."""

    first_subscribed: str
    last_subscribed: str
    registration: str
    subscribers: dict[Subscriber, SubscriberInfo]


class SubscriptionTable(EntryCount):
    """Reported total and matching EIDs."""

    prefixes: dict[Eid, Subscription]


class ShowLispServerSubscriptionDetailResult(TypedDict):
    """Map-server subscriptions by LISP router and IID."""

    routers: dict[RouterId, dict[InstanceId, SubscriptionTable]]


_LABELS = {
    "First Subscribed": "first_subscribed",
    "Last Subscribed": "last_subscribed",
    "Registration": "registration",
}


def _subscription(rows: list[str]) -> Subscription:
    start = next(
        (i for i, row in enumerate(rows) if row.startswith("Subscriber ")), len(rows)
    )
    entry = cast(Subscription, read_fields(rows[:start], _LABELS, set(), strict=True))
    for endpoint, body in blocks(rows[start:], rf"Subscriber ({ENDPOINT})"):
        fields = [line.replace("xTR-ID ", "xTR-ID: ", 1) for line in body]
        info = read_fields(
            fields,
            {"xTR-ID": "xtr_id", "Subscriber Index": "subscriber_index"},
            {"subscriber_index"},
            strict=True,
        )
        add(
            entry.setdefault("subscribers", {}),
            endpoint[1],
            cast(SubscriberInfo, info),
            endpoint[0],
        )
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {SERVICE} server subscription (?:detail|(?P<eid_prefix>{NAME}))",
    doc_template=f"{SCOPED_DOC} <service> server subscription "
    f"{{detail | <eid-prefix>}}",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {AF} server subscription (?P<eid_prefix>{NAME})",
    doc_template=f"{TABLE_DOC} <address-family> server subscription <eid-prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} ethernet server subscription address-resolution "
    rf"(?:detail|(?P<eid>{IP_EID}))",
    doc_template=f"{SCOPED_DOC} ethernet server subscription address-resolution "
    f"{{detail | <eid>}}",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} ethernet server subscription address-resolution "
    rf"(?:detail|(?P<eid>{IP_EID}))",
    doc_template=f"{TABLE_DOC} ethernet server subscription address-resolution "
    f"{{detail | <eid>}}",
)
class ShowLispServerSubscriptionDetailParser(
    BaseParser[
        ShowLispServerSubscriptionDetailResult,
        "ShowLispServerSubscriptionDetailResultWithNulls",
    ]
):
    """Parse LISP server subscription detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispServerSubscriptionDetailResult:
        """Associate subscriber blocks with their preceding EID."""
        result = ShowLispServerSubscriptionDetailResult(routers={})
        for title, rows in blocks(lines(output), MS_HEADER):
            router, iid, count = title.groups()
            prefixes: dict[str, Subscription] = {}
            for prefix, body in blocks(rows, r"Eid Prefix:\s+(\S+)"):
                add(prefixes, prefix[1], _subscription(body), prefix[0])
            report = SubscriptionTable(
                prefixes=prefixes, **entry_count(count, title[0], rows)
            )
            add(result["routers"].setdefault(router, {}), iid, report, title[0])
        return result
