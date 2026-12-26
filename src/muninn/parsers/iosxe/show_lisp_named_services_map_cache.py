"""Parse IOS-XE LISP named service mapping caches."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import add, blocks, counter_value
from muninn.parsers.iosxe._lisp_eid import (
    PRIORITY_WEIGHT,
    SCOPED,
    SCOPED_DOC,
    SERVICE_HEADER,
    InstanceId,
    Locator,
    RouterId,
    Service,
    aligned,
    expect,
    fields,
    present,
    sections,
    split_at,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_named_services_map_cache import (
        ShowLispNamedServicesMapCacheResultWithNulls,
    )


class CacheLocator(TypedDict, total=False):
    """Locator reachability, preference, and probe history."""

    uptime: str
    state: str
    priority: int
    weight: int
    encap_iid: str
    last_up_down_state_change: str
    up_down_state_change_count: int
    last_route_reachability_change: str
    route_reachability_change_count: int
    last_priority_change: str
    last_weight_change: str
    last_rloc_probe_sent: str
    rtt_ms: int


class Mapping(TypedDict, total=False):
    """Mapping summary and optional details from a prefix lookup."""

    uptime: str
    expires: str
    via: str
    state: str
    flags: list[str]
    sources: list[str]
    detail_state: str
    last_modified: str
    map_source: str
    activity: str
    packets_out: int
    bytes_out: int
    locators: dict[Locator, CacheLocator]


class MappingCache(TypedDict, total=False):
    """Instance cache or its reported lookup status."""

    eid_table: str
    entries: int
    mappings: dict[Service, Mapping]
    disabled_eid_table: str
    eid_not_found: str


class ShowLispNamedServicesMapCacheResult(TypedDict):
    """Mapping caches by LISP router and IID."""

    routers: dict[RouterId, dict[InstanceId, MappingCache]]


_HEADER = rf"LISP DN Mapping Cache {SERVICE_HEADER}, ({NUMBER}) entries"
_MAPPING = r"\s*([^,\s]+),\s+uptime:\s+.+"
_SUMMARY = (
    r"[^, ]+, uptime: (?P<uptime>[^,]+), expires: (?P<expires>[^,]+), "
    r"via (?P<via>[^,]+), (?P<state>[^,]+)(?:, (?P<flags>.+))?"
)
_DETAILS = (
    r"Sources: (?P<sources>.+)",
    r"State: (?P<detail_state>[^,]+), last modified: (?P<last_modified>[^,]+), "
    r"map-source: (?P<map_source>\S+)",
    r"(?P<activity>[^,]+), Packets out: "
    rf"(?P<packets_out>{NUMBER})\((?P<bytes_out>{NUMBER}) bytes\)",
)
_LOCATOR = rf"\s*({IPV4_ADDRESS})\s+.+"
_HISTORY = (
    rf"{IPV4_ADDRESS} (?P<uptime>\S+) (?P<state>\S+) "
    rf"{PRIORITY_WEIGHT} (?P<encap_iid>\S+)",
    r"Last up-down state change: (?P<last_up_down_state_change>[^,]+), "
    rf"state change count: (?P<up_down_state_change_count>{NUMBER})",
    r"Last route reachability change: (?P<last_route_reachability_change>[^,]+), "
    rf"state change count: (?P<route_reachability_change_count>{NUMBER})",
    r"Last priority / weight change: "
    r"(?P<last_priority_change>(?i:n/a)|[^/]+)/(?P<last_weight_change>\S+)",
    r"RLOC-probing loc-status algorithm:",
    r"Last RLOC-probe sent: (?P<last_rloc_probe_sent>\S+)"
    rf"(?: \(rtt (?:(?P<rtt_ms>{NUMBER})ms|{PLACEHOLDER})\))?",
)
_COUNTERS = (
    "priority",
    "weight",
    "up_down_state_change_count",
    "route_reachability_change_count",
    "rtt_ms",
)


def _locators(rows: list[str]) -> dict[str, CacheLocator]:
    columns = rows[0] if rows else ""
    expect(rows, "Locator Uptime State Pri/Wgt Encap-IID")
    locators: dict[str, CacheLocator] = {}
    for header, details in blocks(rows, _LOCATOR):
        row = next(aligned([header[0]], columns, _HISTORY[0]))
        values = fields([row, *details], _HISTORY, counters=_COUNTERS)
        add(locators, header[1], cast(CacheLocator, values), header[0])
    if not locators:
        raise ValueError("Missing mapping cache locators")
    return locators


def _mapping(header: str, rows: list[str]) -> Mapping:
    details, locators = split_at(rows, "Locator ")
    values = fields([header], (_SUMMARY,))
    extra = fields(details, _DETAILS, counters=("packets_out", "bytes_out"))
    values.update(extra)
    for key in ("sources", "flags"):
        if key in values:
            values[key] = re.split(r",\s*", str(values[key]))
    entry = cast(Mapping, values)
    if locators:
        entry["locators"] = _locators(locators)
    return entry


def _cache(rows: list[str]) -> tuple[str, str, MappingCache]:
    line = expect(rows, _HEADER)
    router, eid_table, iid, count = line.groups()
    mappings: dict[str, Mapping] = {}
    for header, body in blocks(rows, _MAPPING):
        add(mappings, header[1], _mapping(header[0], body), header[0])
    if not mappings:
        raise ValueError("Missing LISP mappings")
    cache = MappingCache(mappings=mappings)
    if (total := counter_value(count, line[0])) is not None:
        cache["entries"] = total
    if present(eid_table):
        cache["eid_table"] = eid_table
    return router, iid, cache


def _instance(
    router: str | None, iid: str | None, rows: list[str]
) -> tuple[str, str, MappingCache]:
    if router is None or iid is None:
        return _cache(rows)
    if not rows:
        # A wildcard response can end at an instance banner.
        return router, iid, {}
    if rows[0].startswith("% EID ") and len(rows) > 1:
        raise ValueError(f"Unexpected map-cache reply: {rows}")
    if rows == ["% EID table not enabled for DN."]:
        return router, iid, {"disabled_eid_table": "DN"}
    if len(rows) == 1 and (
        miss := re.fullmatch(r"% EID (\S+) not found in cache\.", rows[0])
    ):
        return router, iid, {"eid_not_found": miss[1]}
    header = rows[0]
    actual_router, actual_iid, cache = _cache(rows)
    if (router, iid) != (actual_router, actual_iid):
        raise ValueError(f"Conflicting map-cache header: {header}")
    return router, iid, cache


@register(
    OS.CISCO_IOSXE,
    SCOPED + r" named-services map-cache(?: (?P<eid_prefix>[^\s|]+))?",
    doc_template=SCOPED_DOC + " named-services map-cache [<eid-prefix>]",
)
class ShowLispNamedServicesMapCacheParser(
    BaseParser[
        ShowLispNamedServicesMapCacheResult,
        "ShowLispNamedServicesMapCacheResultWithNulls",
    ]
):
    """Parse LISP named service mapping caches."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispNamedServicesMapCacheResult:
        """Preserve lookup replies for each instance in a wildcard query."""
        result = ShowLispNamedServicesMapCacheResult(routers={})
        for banner_router, banner_iid, rows in sections(output, _HEADER):
            router, iid, cache = _instance(banner_router, banner_iid, rows)
            add(
                result["routers"].setdefault(router, {}),
                iid,
                cache,
                f"router lisp {router} instance-id {iid}",
            )
        return result
