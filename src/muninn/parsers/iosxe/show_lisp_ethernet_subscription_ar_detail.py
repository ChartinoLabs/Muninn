"""Parse IOS-XE LISP Ethernet address-resolution subscription details."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, blocks
from muninn.parsers.iosxe._lisp_instance import (
    EID_TABLE,
    IP,
    LOCATOR,
    ROUTER,
    InstanceId,
    MapServer,
    RouterId,
    table_rows,
    values,
)
from muninn.parsers.iosxe._lisp_subscription import sources, subscriptions
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_subscription_ar_detail import (
        LispSubscriptionDetailResultWithNulls,
    )


class MapServerState(TypedDict):
    """Reported state of a subscription at one map server."""

    state: NotRequired[str]


class SubscriptionDetail(TypedDict):
    """Timers, sources, and map-server states for one subscription."""

    uptime: NotRequired[str]
    last_change: NotRequired[str]
    sources: NotRequired[list[str]]
    map_servers: NotRequired[dict[MapServer, MapServerState]]


class SubscriptionDetails(TypedDict):
    """Address-resolution subscriptions for an EID table."""

    eid_table: NotRequired[str]
    entries: NotRequired[int]
    prefixes: dict[Prefix, SubscriptionDetail]


class LispSubscriptionDetailResult(TypedDict):
    """Subscription details by router and instance."""

    routers: dict[RouterId, dict[InstanceId, SubscriptionDetails]]


_PREFIX = rf"({IP}/\d+), Uptime:\s+({CELL}), Last-change:\s+({CELL})"


def _detail(match: re.Match[str], body: list[str]) -> SubscriptionDetail:
    entry = cast(SubscriptionDetail, values(uptime=match[2], last_change=match[3]))
    if body and body[0].startswith("Source:"):
        if reported := sources(body[0].removeprefix("Source:")):
            entry["sources"] = reported
        body = body[1:]
    if not body:
        return entry
    if body[0].split() != ["Map-server", "State"]:
        raise ValueError(f"Expected map-server table: {body[0]}")
    servers: dict[str, MapServerState] = {}
    pattern = re.compile(rf"({IP})\s+(.+)")
    for row in table_rows(body, pattern):
        if not (m := pattern.fullmatch(row)):
            raise ValueError(f"Invalid map-server state: {row}")
        add(servers, m[1], cast(MapServerState, values(state=m[2])), row)
    entry["map_servers"] = servers
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"{EID_TABLE} ethernet subscription address-resolution"
    rf" (?:detail|(?P<eid>{IP}(?:/\d+)?))",
    doc_template=(
        "show lisp eid-table <eid-table>"
        " ethernet subscription address-resolution {detail | <eid>}"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} ethernet subscription address-resolution"
    rf" (?:detail|(?P<eid>{IP}(?:/\d+)?))",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id <instance-id>"
        " ethernet subscription address-resolution {detail | <eid>}"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ethernet subscription address-resolution"
    rf" (?:detail|(?P<eid>{IP}(?:/\d+)?))",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet subscription address-resolution {detail | <eid>}"
    ),
)
class ShowLispSubscriptionDetailParser(
    BaseParser[LispSubscriptionDetailResult, "LispSubscriptionDetailResultWithNulls"]
):
    """Parse LISP Ethernet address-resolution subscription details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispSubscriptionDetailResult:
        """Read Ethernet address-resolution subscription details."""
        result = LispSubscriptionDetailResult(routers={})
        for router, iid, fields, rows in subscriptions(output, server=False):
            table = cast(SubscriptionDetails, fields)
            result["routers"].setdefault(router, {})[iid] = table
            for match, body in blocks(rows, _PREFIX):
                add(table["prefixes"], match[1], _detail(match, body), match[0])
        return result
