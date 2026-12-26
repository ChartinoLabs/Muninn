"""Parse IOS-XE LISP route import map cache output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    Prefix,
    SchemaDoc,
)
from muninn.tags import ParserTag

from ._fields import add, is_placeholder
from ._lisp_reports import (
    IP_AF,
    IP_EID,
    IP_PREFIX,
    SCOPED,
    SCOPED_DOC,
    TABLE,
    TABLE_DOC,
    check_scope,
    labeled_rows,
    match_row,
    sections,
    values,
)
from ._lisp_tables import InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_route_import_map_cache import (
        ShowLispRouteImportMapCacheResultWithNulls,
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


class ShowLispRouteImportMapCacheResult(TypedDict):
    """Route imports with or without router banners."""

    instances: NotRequired[dict[InstanceId, Instance]]
    routers: NotRequired[dict[RouterId, dict[InstanceId, Instance]]]


_HEADER = (
    r"LISP (\S+) imported routes for (?:LISP (?P<router>\d+) )?EID-table (?:vrf "
    r")?(\S+) \(IID (\d+)\)"
)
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
    for row, cells in labeled_rows(rows[1], rows[2:]):
        if len(cells) != 6 or not re.fullmatch(IP_PREFIX, cells[0]):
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
    if iid and iid != header[4]:
        raise ValueError(f"Conflicting instance: {rows[0]}")
    entry = instances.setdefault(header[4], Instance())
    tables = entry.setdefault("address_families", {}).setdefault(header[1], {})
    add(tables, header[3], _imports(rows[1:]), rows[0])


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {IP_AF} route-import map-cache(?: (?P<eid>{IP_EID}))?",
    doc_template=f"{SCOPED_DOC} <address-family> route-import map-cache [<eid>]",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} route-import map-cache(?: (?P<eid>{IP_EID}))?",
    doc_template=f"{TABLE_DOC} <address-family> route-import map-cache [<eid>]",
)
class ShowLispRouteImportMapCacheParser(
    BaseParser[
        ShowLispRouteImportMapCacheResult, "ShowLispRouteImportMapCacheResultWithNulls"
    ]
):
    """Parse LISP route import map cache reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispRouteImportMapCacheResult:
        """Keep each EID table and disabled address family under its IID."""
        result = ShowLispRouteImportMapCacheResult()
        for router, iid, rows in sections(output, _HEADER):
            if rows and (header := re.fullmatch(_HEADER, rows[0])):
                check_scope(router, iid, header["router"], header[4], rows[0])
                router = router or header["router"]
            if router is None:
                instances = result.setdefault("instances", {})
            else:
                instances = result.setdefault("routers", {}).setdefault(router, {})
            _instance(instances, rows, iid)
        return result
