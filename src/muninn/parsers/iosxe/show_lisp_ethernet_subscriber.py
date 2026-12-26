"""Parse IOS-XE LISP Ethernet subscribers."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, counter_value
from muninn.parsers.iosxe._lisp_instance import (
    LOCATOR,
    PEER,
    ROUTER,
    VLAN,
    Endpoint,
    lines,
    table_rows,
    values,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_subscriber import (
        LispEthernetSubscriberResultWithNulls,
    )


class Subscriber(TypedDict):
    """Subscription type for a subscriber endpoint."""

    type: NotRequired[str]


class LispEthernetSubscriberResult(TypedDict):
    """Subscriber endpoints and the total as printed."""

    entries_total: NotRequired[int]
    subscribers: dict[Endpoint, Subscriber]


@register(
    OS.CISCO_IOSXE,
    rf"{VLAN} ethernet subscriber(?: address-resolution)?",
    doc_template=(
        "show lisp eid-table vlan <vlan> ethernet subscriber [address-resolution]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} ethernet subscriber(?: address-resolution)?",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id <instance-id>"
        " ethernet subscriber [address-resolution]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ethernet subscriber(?: address-resolution)?",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet subscriber [address-resolution]"
    ),
)
class ShowLispEthernetSubscriberParser(
    BaseParser[LispEthernetSubscriberResult, "LispEthernetSubscriberResultWithNulls"]
):
    """Parse LISP Ethernet subscribers."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispEthernetSubscriberResult:
        """Read Ethernet subscribers."""
        rows = lines(output)
        if len(rows) < 4 or rows[0] != "LISP Subscriber Information":
            raise ValueError(f"Invalid subscriber table: {rows[:4]}")
        total = re.fullmatch(rf"Entries total ({CELL})", rows[1])
        if not total or rows[2].split() != ["Subscriber", "Type"]:
            raise ValueError(f"Invalid subscriber header: {rows[1:3]}")
        subscribers: dict[str, Subscriber] = {}
        pattern = re.compile(rf"({PEER})\s+({CELL})")
        for row in table_rows(rows[2:], pattern):
            if not (m := pattern.fullmatch(row)):
                raise ValueError(f"Invalid subscriber: {row}")
            add(subscribers, m[1], cast(Subscriber, values(type=m[2])), row)
        result = LispEthernetSubscriberResult(subscribers=subscribers)
        if (count := counter_value(total[1], rows[1])) is not None:
            result["entries_total"] = count
        return result
