"""Parse HP Comware 'display ip routing-table' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import (
    cells,
    columns,
    insert,
    lines,
    port,
    table,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_ip_routing_table import (
        DisplayIpRoutingTableResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Route protocol.")]
NextHop = Annotated[str, SchemaDoc("Next-hop address.")]


class Route(TypedDict, total=False):
    """Metrics of one path through the next hop."""

    preference: int
    cost: int


class DisplayIpRoutingTableResult(TypedDict):
    """Printed totals and paths by destination, protocol, next hop, and interface."""

    destinations: NotRequired[int]
    routes: NotRequired[int]
    entries: dict[Prefix, dict[Protocol, dict[NextHop, dict[InterfaceName, Route]]]]


_TOTALS = re.compile(r"Destinations\s*:\s*(\S+)\s+Routes\s*:\s*(\S+)")
_PATH = re.compile(
    rf"(?:(?:({IPV4_PREFIX})\s+)?(\S+)\s+(\S+)\s+(\S+)\s+)?({IPV4_ADDRESS})\s+(\S+)"
)


def _path(row: str, heading: str) -> tuple[str, ...]:
    match = _PATH.fullmatch(row)
    if match and not (match[2] and re.fullmatch(IPV4_PREFIX, match[2])):
        return match.groups("")
    # A prefix cannot be the protocol of a continuation. Locate blank
    # metrics by the column headings before considering a shorter row.
    starts = [m.start() for m in re.finditer(r"\S+", heading)]
    prefix, protocol, preference, cost, hop, interface = columns(row, starts)
    if (
        populated(protocol)
        and re.fullmatch(IPV4_PREFIX, prefix)
        and re.fullmatch(IPV4_ADDRESS, hop)
    ):
        return prefix, protocol, preference, cost, hop, interface
    raise ValueError(f"Invalid route: {row}")


@register(OS.HP_COMWARE, "display ip routing-table")
class DisplayIpRoutingTableParser(
    BaseParser[DisplayIpRoutingTableResult, "DisplayIpRoutingTableResultWithNulls"]
):
    """Parse 'display ip routing-table'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> DisplayIpRoutingTableResult:
        """Parse the output of 'display ip routing-table'."""
        rows = lines(output)
        result = DisplayIpRoutingTableResult(entries={})
        if totals := _TOTALS.fullmatch(rows[0]):
            keys = ("destinations", "routes")
            cast(dict, result).update(
                cells(rows.pop(0), keys, totals.groups(), numbers=keys)
            )
        prefix = protocol = None
        metrics = Route()
        for row in table(rows, "Destination/Mask Proto Pre Cost NextHop Interface"):
            destination, proto, preference, cost, hop, name = _path(row, rows[0])
            if proto and not populated(proto):
                raise ValueError(f"Invalid route: {row}")
            if destination:
                prefix = destination
            if proto:
                protocol = proto
                keys = ("preference", "cost")
                metrics = cast(
                    Route, cells(row, keys, (preference, cost), numbers=keys)
                )
            if not prefix or not protocol:
                raise ValueError(f"Orphan route continuation: {row}")
            routes = result["entries"].setdefault(prefix, {}).setdefault(protocol, {})
            insert(
                routes.setdefault(hop, {}),
                port(name, row),
                metrics.copy(),
                row,
            )
        return result
