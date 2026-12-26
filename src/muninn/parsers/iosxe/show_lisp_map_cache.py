"""Parse IOS-XE LISP map cache output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    VlanId,
    VrfName,
)
from muninn.tags import ParserTag

from ._cli import NUMBER, PLACEHOLDER
from ._fields import CELL, add, blocks
from ._lisp_publication import PRIORITY_WEIGHT, locator_affinities
from ._lisp_reports import (
    INSTANCE_DOC,
    IP_AF,
    IP_EID,
    MAC_EID,
    NAME,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    TABLE,
    TABLE_DOC,
    aligned_row,
    check_scope,
    fields,
    match_row,
    present,
    sections,
    split_at,
)
from ._lisp_tables import Eid, InstanceId, Locator, RouterId
from ._security import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_map_cache import ShowLispMapCacheResultWithNulls


class CacheLocator(TypedDict, total=False):
    """Locator forwarding attributes, changes and RLOC probes."""

    uptime: str
    state: str
    priority: int
    weight: int
    encap_iid: str
    metric: int
    last_up_down_state_change: str
    up_down_state_change_count: int
    last_route_reachability_change: str
    route_reachability_change_count: int
    last_priority_change: str
    last_weight_change: str
    last_rloc_probe_sent: str
    rtt_ms: int
    next_rloc_probe_in: str
    affinity_ids: list[str]


class Mapping(TypedDict, total=False):
    """Mapping attributes, traffic counters and forwarding destinations."""

    uptime: str
    expires: str
    via: str
    flags: list[str]
    detail_state: str
    encapsulating_dynamic_eid_traffic: bool
    sgt: int
    software_only: bool
    negative_cache_action: str
    action: str
    encapsulating_to_proxy_etr: bool
    sources: list[str]
    state: str
    last_modified: str
    map_source: str
    activity: str
    packets_out: int
    bytes_out: int
    counters_accurate: bool
    approximate_age: str
    configured_as_eid_address_space: bool
    locators: dict[Locator, CacheLocator]
    petrs: dict[Locator, CacheLocator]


class Cache(TypedDict):
    """EID table IID, reported count, and cached mappings."""

    eid_table: NotRequired[str]
    iid: str
    entries: NotRequired[int]
    mappings: dict[Eid, Mapping]


class Tables(TypedDict):
    """Cache scoped to an EID table when one is reported."""

    vrfs: NotRequired[dict[VrfName, Cache]]
    vlans: NotRequired[dict[VlanId, Cache]]
    cache: NotRequired[Cache]
    eid_table_enabled: NotRequired[bool]


class Instance(TypedDict):
    """An instance banner can appear on its own."""

    eid_not_found: NotRequired[str]
    address_families: NotRequired[dict[AddressFamily, Tables]]


class ShowLispMapCacheResult(TypedDict):
    """Mapping caches by router and instance."""

    routers: NotRequired[dict[RouterId, dict[InstanceId, Instance]]]
    instances: NotRequired[dict[InstanceId, Instance]]


_ADDRESS = rf"(?:{IP_ADDRESS}|{MAC_ADDRESS})"
_LOOKUP = rf"(?P<prefix>{_ADDRESS}(?:/\d+)?)"
_HEADER = (
    r"LISP (\S+) Mapping Cache for (?:LISP (\d+) )?EID-table "
    rf"(?:vrf (\S+)|Vlan ({NUMBER})|(default|N/A)) \(IID (\d+)\), ({NUMBER}) entries"
)
_CHANGES = (
    r"Last up-down state change: (?P<last_up_down_state_change>\S+), state change "
    rf"count: (?P<up_down_state_change_count>{NUMBER})",
    r"Last route reachability change: (?P<last_route_reachability_change>\S+), state "
    rf"change count: (?P<route_reachability_change_count>{NUMBER})",
    r"Last priority / weight change: "
    rf"(?P<last_priority_change>{PLACEHOLDER}|[^/]+)/"
    rf"(?P<last_weight_change>{PLACEHOLDER}|[^/]+)",
    r"RLOC-probing loc-status algorithm:",
    r"Last RLOC-probe sent: (?P<last_rloc_probe_sent>\S+)"
    rf"(?: \(rtt (?:(?P<rtt_ms>{NUMBER})ms|{PLACEHOLDER})\))?",
    r"Next RLOC-probe in: (?P<next_rloc_probe_in>\S+)",
)


def _locator_rows(rows: list[str]) -> list[str]:
    """Join wrapped addresses and restore blank columns before reading history."""
    header = rows[0]
    starts = tuple(m.start() for m in re.finditer(r"\S+", header))
    data = []
    pending = iter(rows[1:])
    for row in pending:
        if re.fullmatch(_ADDRESS, row.strip()):
            row += " " + next(pending, "").strip()
        if re.match(_ADDRESS, row.strip()):
            row = aligned_row(row.lstrip(), tuple(i - starts[0] for i in starts[1:]))
        data.append(" ".join(row.split()))
    return data


def _locators(rows: list[str]) -> dict[str, CacheLocator]:
    title = " ".join(rows[0].split())
    match_row(
        r"(?:Locator|PETR) Uptime State Pri/Wgt(?: Encap-IID(?: Metric)?)?", title
    )
    pattern = rf"({_ADDRESS}) (?P<uptime>{CELL}) (?P<state>.+?) {PRIORITY_WEIGHT}"
    if "Encap-IID" in title:
        pattern += rf"(?: (?P<encap_iid>{NUMBER}))?"
    if title.endswith(" Metric"):
        pattern += rf"(?: (?P<metric>{NUMBER}))?"
    locators: dict[str, CacheLocator] = {}
    for header, details in blocks(_locator_rows(rows), pattern):
        history, affinity = split_at(details, "Affinity-id:")
        data = fields(
            [header[0], *history],
            (pattern, *_CHANGES),
            numbers=(
                "priority",
                "weight",
                "metric",
                "up_down_state_change_count",
                "route_reachability_change_count",
                "rtt_ms",
            ),
        )
        entry = cast(CacheLocator, data)
        if ids := locator_affinities(affinity):
            entry["affinity_ids"] = ids
        add(locators, header[1], entry, header[0])
    if not locators:
        raise ValueError(f"Missing locators: {rows[0]}")
    return locators


_MAPPING = (
    rf"([^,\s]+), uptime: (?P<uptime>{CELL}), expires: (?P<expires>{CELL}), via "
    r"(?P<via>[^,]+)(?:, (?P<state>[^,]+))?(?:, (?P<flags>.+))?"
)
_DETAILS = (
    rf"SGT: (?P<sgt>{NUMBER})(?:, (?P<software_only>software only))?",
    r"Negative cache entry, action: (?P<negative_cache_action>.+)",
    r"action: (?P<action>.+)",
    r"(?P<encapsulating_to_proxy_etr>Encapsulating to proxy ETR)",
    r"(?P<encapsulating_dynamic_eid_traffic>Encapsulating dynamic-EID traffic)",
    r"(?P<configured_as_eid_address_space>Configured as EID address space)",
    r"Sources: (?P<sources>.+)",
    r"State: (?P<detail_state>.+), last modified: (?P<last_modified>\S+), "
    r"map-source: (?P<map_source>\S+)",
    rf"(?P<activity>[^,]+), Packets out: "
    rf"(?P<packets_out>{NUMBER})\((?P<bytes_out>{NUMBER}) bytes\)"
    r"(?:, (?P<counters_accurate>counters are not accurate))?(?: \(~ "
    r"(?P<approximate_age>\S+) ago\))?",
)


def _mapping(header: str, rows: list[str]) -> Mapping:
    details, locators = split_at(rows, ("Locator ", "PETR "))
    data = fields(
        [header, *details],
        (_MAPPING, *_DETAILS),
        numbers=("sgt", "packets_out", "bytes_out"),
        lists=("flags", "sources"),
    )
    for flag in (
        "software_only",
        "encapsulating_to_proxy_etr",
        "configured_as_eid_address_space",
        "encapsulating_dynamic_eid_traffic",
        "counters_accurate",
    ):
        if flag in data:
            data[flag] = flag != "counters_accurate"
    entry = cast(Mapping, data)
    if locators:
        if locators[0].strip().startswith("PETR "):
            entry["petrs"] = _locators(locators)
        else:
            entry["locators"] = _locators(locators)
    return entry


def _cache(header: re.Match[str], rows: list[str], instance: Instance) -> None:
    family, _, vrf, vlan, table, iid, count = header.groups()
    cache = Cache(iid=iid, mappings={})
    if present(count):
        cache["entries"] = int(count)
    for prefix, body in blocks(rows, _MAPPING):
        add(cache["mappings"], prefix[1], _mapping(prefix[0], body), prefix[0])
    if not rows and cache.get("entries") != 0:
        raise ValueError(f"Missing {family} cache entries after {header[0]}")
    tables = instance.setdefault("address_families", {}).setdefault(family, {})
    if vrf:
        add(tables.setdefault("vrfs", {}), vrf, cache, header[0])
    elif vlan and present(vlan):
        add(tables.setdefault("vlans", {}), vlan, cache, header[0])
    elif "cache" in tables:
        raise ValueError(f"Duplicate cache: {header[0]}")
    else:
        if table and present(table):
            cache["eid_table"] = table
        tables["cache"] = cache


def _notice(rows: list[str], iid: str, instances: dict[str, Instance]) -> None:
    if not rows:
        add(instances, iid, {}, f"instance-id {iid}")
        return
    if len(rows) > 1:
        raise ValueError(f"Unexpected cache row: {rows[1]}")
    if disabled := re.fullmatch(r"% EID table not enabled for (\S+)\.", rows[0]):
        families = instances.setdefault(iid, {}).setdefault("address_families", {})
        add(families, disabled[1], {"eid_table_enabled": False}, rows[0])
    else:
        miss = match_row(r"% EID (\S+) not found in cache\.", rows[0])
        add(instances, iid, {"eid_not_found": miss[1]}, rows[0])


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {SERVICE} map-cache",
    doc_template=f"{SCOPED_DOC} <service> map-cache",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {IP_AF} map-cache (?P<prefix>{IP_EID})",
    doc_template=f"{SCOPED_DOC} <address-family> map-cache <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} map-cache",
    doc_template=f"{TABLE_DOC} <address-family> map-cache",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp eid-table vrf (?P<vrf>{NAME}) {IP_AF} map-cache (?P<prefix>{IP_EID})",
    doc_template="show lisp eid-table vrf <vrf> <address-family> map-cache <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} named-services map-cache (?P<eid_prefix>{NAME})",
    doc_template=f"{SCOPED_DOC} named-services map-cache <eid-prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"sh(?:ow)? lisp(?: (?P<lisp_id>\d+|all))? instance-id (?P<instance_id>\d+|\*) "
    rf"ethernet map-cache (?P<eid_prefix>{MAC_EID})",
    doc_template=f"{INSTANCE_DOC} ethernet map-cache <eid-prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"sh(?:ow)? lisp eid-table vlan (?P<vlan>\d+) ethernet map-cache "
    rf"(?P<eid_prefix>{MAC_EID})",
    doc_template="show lisp eid-table vlan <vlan> ethernet map-cache <eid-prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?P<locator_table>{NAME}) ethernet map-cache "
    rf"(?P<eid_prefix>{MAC_EID})",
    doc_template="show lisp locator-table <locator-table> ethernet map-cache "
    "<eid-prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} ethernet map-cache address-resolution {_LOOKUP}",
    doc_template=f"{SCOPED_DOC} ethernet map-cache address-resolution <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} ethernet map-cache reverse-address-resolution(?: {_LOOKUP})?",
    doc_template=f"{SCOPED_DOC} ethernet map-cache reverse-address-resolution "
    f"[<prefix>]",
)
@register(
    OS.CISCO_IOSXE,
    rf"sh lisp locator-table (?P<locator_table>{NAME}) instance-id "
    rf"(?P<instance_id>\d+|\*) ethernet map-cache reverse-address-resolution(?: "
    rf"{_LOOKUP})?",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ethernet map-cache reverse-address-resolution [<prefix>]",
)
class ShowLispMapCacheParser(
    BaseParser[ShowLispMapCacheResult, "ShowLispMapCacheResultWithNulls"]
):
    """Parse LISP map cache reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispMapCacheResult:
        """Keep the banner IID and the EID table IID even when they differ."""
        result = ShowLispMapCacheResult()
        for router, banner, rows in sections(output, _HEADER, aligned=False):
            if banner and (not rows or rows[0].startswith("% ")):
                if not router:
                    raise ValueError(f"Missing router for IID {banner}")
                _notice(
                    rows,
                    banner,
                    result.setdefault("routers", {}).setdefault(router, {}),
                )
                continue
            if not rows:
                raise ValueError(f"Missing cache for router {router}")
            for header, body in blocks(rows, _HEADER):
                check_scope(router, None, header[2], header[6], header[0])
                if process := router or header[2]:
                    instances = result.setdefault("routers", {}).setdefault(process, {})
                else:
                    instances = result.setdefault("instances", {})
                _cache(header, body, instances.setdefault(banner or header[6], {}))
        return result
