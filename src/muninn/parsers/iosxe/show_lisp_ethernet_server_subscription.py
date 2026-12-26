"""Parse IOS-XE LISP Ethernet map-server subscription tables."""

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
    counts,
    values,
)
from muninn.parsers.iosxe._lisp_subscription import subscriptions
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_server_subscription import (
        LispEthernetServerSubscriptionResultWithNulls,
    )


class Subscription(TypedDict):
    """Registration and subscriber count for one EID."""

    registration: NotRequired[str]
    created: NotRequired[str]
    last_update: NotRequired[str]
    subscribers: NotRequired[int]


class ServerTable(TypedDict):
    """Map-server subscriptions for one IID."""

    entries: NotRequired[int]
    prefixes: dict[EidPrefix, Subscription]


class LispEthernetServerSubscriptionResult(TypedDict):
    """Map-server tables by LISP router and instance."""

    routers: dict[RouterId, dict[InstanceId, ServerTable]]


_COLUMNS = "Prefix Registration Created Last Update Subscribers"
_ROW = re.compile(rf"({EID})\s+({CELL})\s+({CELL})\s+({CELL})\s+({CELL})")


@register(
    OS.CISCO_IOSXE,
    rf"{VLAN} ethernet server subscription(?: address-resolution)?",
    doc_template=(
        "show lisp eid-table vlan <vlan>"
        " ethernet server subscription [address-resolution]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} ethernet server subscription(?: address-resolution)?",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id <instance-id>"
        " ethernet server subscription [address-resolution]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ethernet server subscription(?: address-resolution)?",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet server subscription [address-resolution]"
    ),
)
class ShowLispEthernetServerSubscriptionParser(
    BaseParser[
        LispEthernetServerSubscriptionResult,
        "LispEthernetServerSubscriptionResultWithNulls",
    ]
):
    """Parse LISP Ethernet map-server subscription tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispEthernetServerSubscriptionResult:
        """Read Ethernet map-server subscription tables."""
        result = LispEthernetServerSubscriptionResult(routers={})
        for router, iid, fields, rows in subscriptions(
            output, server=True, columns=_COLUMNS, pattern=_ROW
        ):
            table = cast(ServerTable, fields)
            result["routers"].setdefault(router, {})[iid] = table
            for row in rows:
                if not (m := _ROW.fullmatch(row)):
                    raise ValueError(f"Invalid map-server subscription: {row}")
                attrs = values(registration=m[2], created=m[3], last_update=m[4])
                entry = cast(Subscription, attrs | counts(row, subscribers=m[5]))
                add(table["prefixes"], m[1], entry, row)
        return result
