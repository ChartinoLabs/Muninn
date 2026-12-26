"""Parse IOS-XE LISP IPv6 route-import map-cache output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._lisp_eid import (
    EID,
    EID_DOC,
    FILTER,
    INSTANCE,
    INSTANCE_DOC,
    PREFIX,
    InstanceId,
    RouterId,
    match_row,
    sections,
    values,
)
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_route_import_map_cache import (
        ShowLispIpv6RouteImportMapCacheResultWithNulls,
    )


EidTable = Annotated[str, SchemaDoc("EID table name or VRF.")]


class ImportedRoute(TypedDict):
    """Source and installation information for an imported route."""

    uptime: NotRequired[str]
    source: NotRequired[str]
    rloc_set: NotRequired[str]
    cache_db: NotRequired[str]
    state: NotRequired[str]


class ImportTable(TypedDict):
    """Import limits and routes for one EID table."""

    config: NotRequired[int]
    entries: NotRequired[int]
    limit: NotRequired[int]
    prefixes: dict[Prefix, ImportedRoute]


class Instance(TypedDict):
    """Imported routes or a disabled address family."""

    address_families: NotRequired[dict[AddressFamily, dict[EidTable, ImportTable]]]
    eid_table_enabled: NotRequired[dict[AddressFamily, bool]]


class ShowLispIpv6RouteImportMapCacheResult(TypedDict):
    """Route imports with or without router banners."""

    instances: NotRequired[dict[InstanceId, Instance]]
    routers: NotRequired[dict[RouterId, dict[InstanceId, Instance]]]


_HEADER = r"LISP (\S+) imported routes for EID-table (?:vrf )?(\S+) \(IID (\d+)\)"
_COLUMNS = ["Prefix", "Uptime", "Source", "RLOC-set", "Cache/DB", "State"]


def _imports(rows: list[str]) -> ImportTable:
    if not rows:
        raise ValueError("Missing route import totals")
    totals = match_row(
        r"Config: (?P<config>[^,]+), Entries: (?P<entries>.+) \(limit (?P<limit>.+)\)",
        rows[0],
    )
    result = cast(ImportTable, values(totals, numbers=("config", "entries", "limit")))
    result["prefixes"] = {}
    if len(rows) == 1 and result.get("entries") == 0:
        return result
    if len(rows) < 2 or rows[1].split() != _COLUMNS:
        raise ValueError(f"Invalid route import table: {rows[:2]}")
    if len(rows) == 2 and result.get("entries") != 0:
        raise ValueError(f"Missing route imports: {rows[0]}")
    for row in rows[2:]:
        cells = row.split()
        if len(cells) != 6 or not re.fullmatch(PREFIX, cells[0]):
            raise ValueError(f"Invalid route import: {row}")
        keys = ("uptime", "source", "rloc_set", "cache_db", "state")
        route = {
            k: v for k, v in zip(keys, cells[1:], strict=True) if not is_placeholder(v)
        }
        add(result["prefixes"], cells[0], cast(ImportedRoute, route), row)
    return result


def _instance(instances: dict[str, Instance], rows: list[str], iid: str | None) -> None:
    if (
        iid
        and rows
        and (match := re.fullmatch(r"% EID table not enabled for (\S+)\.", rows[0]))
    ):
        if len(rows) > 1:
            raise ValueError(f"Unexpected import row: {rows[1]}")
        entry = instances.setdefault(iid, Instance())
        add(entry.setdefault("eid_table_enabled", {}), match[1], False, rows[0])
        return
    if not rows:
        raise ValueError(f"Missing import table for IID {iid}")
    header = match_row(_HEADER, rows[0])
    if iid and iid != header[3]:
        raise ValueError(f"Conflicting instance: {rows[0]}")
    entry = instances.setdefault(header[3], Instance())
    tables = entry.setdefault("address_families", {}).setdefault(header[1], {})
    add(tables, header[2], _imports(rows[1:]), rows[0])


@register(OS.CISCO_IOSXE, "show lisp all instance-id * ipv6 route-import map-cache")
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) instance-id \* ipv6 route-import map-cache" + FILTER,
    doc_template="show lisp <lisp-id> instance-id * "
    "ipv6 route-import map-cache [<eid>]",
)
@register(
    OS.CISCO_IOSXE,
    EID + " ipv6 route-import map-cache" + FILTER,
    doc_template=EID_DOC + " ipv6 route-import map-cache [<eid>]",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + " ipv6 route-import map-cache" + FILTER,
    doc_template=INSTANCE_DOC + " ipv6 route-import map-cache [<eid>]",
)
class ShowLispIpv6RouteImportMapCacheParser(
    BaseParser[
        ShowLispIpv6RouteImportMapCacheResult,
        "ShowLispIpv6RouteImportMapCacheResultWithNulls",
    ]
):
    """Read LISP IPv6 route-import map-cache reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6RouteImportMapCacheResult:
        """Keep each EID table and disabled address family under its IID."""
        result = ShowLispIpv6RouteImportMapCacheResult()
        for router, iid, rows in sections(output, _HEADER):
            if router is None:
                instances = result.setdefault("instances", {})
            else:
                instances = result.setdefault("routers", {}).setdefault(router, {})
            _instance(instances, rows, iid)
        return result
