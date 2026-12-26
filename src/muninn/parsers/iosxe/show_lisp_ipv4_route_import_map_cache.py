"""Parse IOS-XE LISP IPv4 route import map cache output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lag import cells
from muninn.parsers.iosxe._lisp_ipv4 import (
    EID,
    EID_TABLE,
    INSTANCE,
    LOCATOR,
    TABLE,
    Instance,
    Router,
    attributes,
    expect,
    present,
    reports,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_route_import_map_cache import (
        ShowLispIpv4RouteImportMapCacheResultWithNulls,
    )


class ImportedRoute(TypedDict, total=False):
    """Imported prefix attributes in the populated columns."""

    uptime: str
    source: str
    rloc_set: str
    cache_db: str
    state: str


class RouteTable(TypedDict):
    """Import configuration, limits and routes."""

    config: NotRequired[int]
    entries: NotRequired[int]
    limit: NotRequired[int]
    prefixes: dict[Prefix, ImportedRoute]


class ShowLispIpv4RouteImportMapCacheResult(TypedDict, total=False):
    """Imported routes by instance and VRF, under a process when printed."""

    routers: dict[Router, dict[Instance, dict[VrfName, RouteTable]]]
    instances: dict[Instance, dict[VrfName, RouteTable]]


def _table(rows: list[str]) -> RouteTable:
    if len(rows) < 2:
        raise ValueError(f"Incomplete route table: {rows}")
    table = cast(
        RouteTable,
        attributes(
            [rows[0]],
            (
                rf"Config: (?P<config>{NUMBER}), Entries: (?P<entries>{NUMBER}) "
                rf"\(limit (?P<limit>{NUMBER})\)",
            ),
            {"config", "entries", "limit"},
        ),
    )
    table["prefixes"] = {}
    expect("Prefix Uptime Source RLOC-set Cache/DB State", " ".join(rows[1].split()))
    names = ("uptime", "source", "rloc_set", "cache_db", "state")
    for line in rows[2:]:
        prefix, *values = cells(line, rows[1])
        if len(values) != len(names) or not re.fullmatch(IPV4_PREFIX, prefix):
            raise ValueError(f"Invalid imported route: {line}")
        fields = dict(zip(names, values, strict=True))
        route = cast(ImportedRoute, {k: v for k, v in fields.items() if present(v)})
        add(table["prefixes"], prefix, route, line)
    if table.get("entries") != 0 and not table["prefixes"]:
        raise ValueError("Missing imported routes")
    return table


@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} route-import map-cache(?: (?P<eid>{EID}))?",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 route-import map-cache [<eid>]",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} route-import map-cache(?: (?P<eid>{EID}))?",
    doc_template="show lisp eid-table [vrf] <eid-table> ipv4 route-import map-cache "
    "[<eid>]",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} route-import map-cache(?: (?P<eid>{EID}))?",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 route-import "
    "map-cache [<eid>]",
)
class ShowLispIpv4RouteImportMapCacheParser(
    BaseParser[
        ShowLispIpv4RouteImportMapCacheResult,
        "ShowLispIpv4RouteImportMapCacheResultWithNulls",
    ]
):
    """Parse LISP IPv4 route import map cache reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4RouteImportMapCacheResult:
        """Read each reported route import map cache section."""
        result = ShowLispIpv4RouteImportMapCacheResult()
        for router, _, rows in reports(output, aligned=True):
            header = expect(
                rf"LISP IPv4 imported routes for (?:LISP (\d+) )?{EID_TABLE}", rows[0]
            )
            router = header[1] or router
            instances = (
                result.setdefault("routers", {}).setdefault(router, {})
                if router
                else result.setdefault("instances", {})
            )
            add(
                instances.setdefault(header[3], {}),
                header[2],
                _table(rows[1:]),
                rows[0],
            )
        return result
