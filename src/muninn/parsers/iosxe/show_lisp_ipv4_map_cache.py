"""Parse IOS-XE LISP IPv4 map cache output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._lisp_ipv4 import (
    ADDRESS,
    EID,
    EID_TABLE,
    INSTANCE,
    LOCATOR,
    PRIORITY_WEIGHT,
    TABLE,
    Instance,
    Locator,
    Router,
    affinity_ids,
    attributes,
    expect,
    present,
    reports,
    split_at,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_map_cache import (
        ShowLispIpv4MapCacheResultWithNulls,
    )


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
    sgt: int
    software_only: bool
    negative_cache_entry: bool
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
    """Reported cache size and mappings in this lookup."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, Mapping]
    banner_instance_id: NotRequired[str]


class ShowLispIpv4MapCacheResult(TypedDict):
    """Mapping caches by process, instance and VRF."""

    routers: dict[Router, dict[Instance, dict[VrfName, Cache]]]


_CHANGES = (
    r"Last up-down state change: (?P<last_up_down_state_change>\S+), state change "
    rf"count: (?P<up_down_state_change_count>{NUMBER})",
    r"Last route reachability change: (?P<last_route_reachability_change>\S+), state "
    rf"change count: (?P<route_reachability_change_count>{NUMBER})",
    r"Last priority / weight change: "
    rf"(?P<last_priority_change>{MISSING}|[^/]+)/"
    rf"(?P<last_weight_change>{MISSING}|[^/]+)",
    r"RLOC-probing loc-status algorithm:",
    r"Last RLOC-probe sent: (?P<last_rloc_probe_sent>\S+) "
    rf"\(rtt (?:(?P<rtt_ms>{NUMBER})ms|{MISSING})\)",
    r"Next RLOC-probe in: (?P<next_rloc_probe_in>\S+)",
)


def _locators(rows: list[str]) -> dict[str, CacheLocator]:
    expect(r"(?:Locator|PETR) Uptime State Pri/Wgt Encap-IID(?: Metric)?", rows[0])
    pattern = (
        rf"({ADDRESS}) (?P<uptime>\S+) (?P<state>.+?) "
        rf"{PRIORITY_WEIGHT}(?: (?P<encap_iid>{NUMBER}))?"
    )
    if rows[0].endswith(" Metric"):
        pattern += rf"(?: (?P<metric>{NUMBER}))?"
    locators: dict[str, CacheLocator] = {}
    for header, details in blocks(rows[1:], pattern):
        fields, affinity = split_at(details, "Affinity-id:")
        values = attributes(
            [header[0], *fields],
            (pattern, *_CHANGES),
            {
                "priority",
                "weight",
                "metric",
                "up_down_state_change_count",
                "route_reachability_change_count",
                "rtt_ms",
            },
        )
        entry = cast(CacheLocator, values)
        if ids := affinity_ids(affinity):
            entry["affinity_ids"] = ids
        add(locators, header[1], entry, header[0])
    if not locators:
        raise ValueError(f"Missing locators: {rows[0]}")
    return locators


_MAPPING = (
    rf"({IPV4_PREFIX}), uptime: (?P<uptime>\S+), expires: (?P<expires>\S+), via "
    r"(?P<via>[^,]+)(?:, (?P<flags>.+))?"
)
_DETAILS = (
    rf"SGT: (?P<sgt>{NUMBER})(?:, (?P<software_only>software only))?",
    r"(?:(?P<negative_cache_entry>Negative cache entry), )?action: (?P<action>.+)",
    r"(?P<encapsulating_to_proxy_etr>Encapsulating to proxy ETR)",
    r"Sources: (?P<sources>.+)",
    r"State: (?P<state>.+), last modified: (?P<last_modified>\S+), map-source: "
    r"(?P<map_source>\S+)",
    rf"(?P<activity>.+), Packets out: (?P<packets_out>{NUMBER})"
    rf"\((?P<bytes_out>{NUMBER}) "
    r"bytes\)(?:, (?P<counters_accurate>counters are not accurate))? \(~ "
    r"(?P<approximate_age>\S+) ago\)",
    r"(?P<configured_as_eid_address_space>Configured as EID address space)",
)


def _mapping(header: str, rows: list[str]) -> Mapping:
    details, locators = split_at(rows, ("Locator ", "PETR "))
    fields = attributes(
        [header, *details],
        (_MAPPING, *_DETAILS),
        {"sgt", "packets_out", "bytes_out"},
    )
    for flag in (
        "negative_cache_entry",
        "software_only",
        "encapsulating_to_proxy_etr",
        "configured_as_eid_address_space",
        "counters_accurate",
    ):
        if flag in fields:
            fields[flag] = flag != "counters_accurate"
    for key in ("flags", "sources"):
        if key in fields:
            fields[key] = str(fields[key]).split(", ")
    entry = cast(Mapping, fields)
    if locators:
        if locators[0].startswith("PETR "):
            entry["petrs"] = _locators(locators)
        else:
            entry["locators"] = _locators(locators)
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"show lisp eid-table vrf (?P<vrf>[^\s|]+) ipv4 map-cache (?P<prefix>{EID})",
    doc_template="show lisp eid-table vrf <vrf> ipv4 map-cache <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} map-cache (?P<prefix>{EID})",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 map-cache <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} map-cache (?P<prefix>{EID})",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 map-cache "
    "<prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} map-cache",
    doc_template="show lisp eid-table [vrf] <eid-table> ipv4 map-cache",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} map-cache",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 map-cache",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} map-cache",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 map-cache",
)
class ShowLispIpv4MapCacheParser(
    BaseParser[ShowLispIpv4MapCacheResult, "ShowLispIpv4MapCacheResultWithNulls"]
):
    """Parse LISP IPv4 map cache reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4MapCacheResult:
        """Read each reported map cache section."""
        result = ShowLispIpv4MapCacheResult(routers={})
        for _, banner_iid, rows in reports(output):
            title = expect(
                rf"LISP IPv4 Mapping Cache for LISP (\d+) {EID_TABLE}, "
                rf"({NUMBER}) entries",
                rows[0],
            )
            cache = Cache(prefixes={})
            if present(title[4]):
                cache["entries"] = int(title[4])
            if banner_iid and banner_iid != title[3]:
                cache["banner_instance_id"] = banner_iid
            for header, details in blocks(rows[1:], _MAPPING):
                add(
                    cache["prefixes"],
                    header[1],
                    _mapping(header[0], details),
                    header[0],
                )
            if cache.get("entries") != 0 and not cache["prefixes"]:
                raise ValueError("Missing mappings")
            add(
                result["routers"].setdefault(title[1], {}).setdefault(title[3], {}),
                title[2],
                cache,
                rows[0],
            )
        return result
