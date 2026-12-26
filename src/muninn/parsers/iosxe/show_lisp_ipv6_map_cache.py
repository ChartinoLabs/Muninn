"""Parse IOS-XE LISP IPv6 map-cache output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.parsers.iosxe._lisp_eid import (
    ADDRESS,
    EID,
    EID_DOC,
    INSTANCE,
    INSTANCE_DOC,
    PREFERENCE,
    PREFIX,
    PREFIX_ARGUMENT,
    SCOPE,
    InstanceId,
    LocatorAddress,
    RouterId,
    affinity_ids,
    fields,
    match_row,
    sections,
    values,
)
from muninn.parsers.iosxe._routing import blocks
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_map_cache import (
        ShowLispIpv6MapCacheResultWithNulls,
    )


class CacheLocator(TypedDict):
    """Locator or proxy ETR, including reachability and probe history."""

    uptime: NotRequired[str]
    state: NotRequired[str]
    priority: NotRequired[int]
    weight: NotRequired[int]
    encap_iid: NotRequired[str]
    metric: NotRequired[int]
    last_up_down_state_change: NotRequired[str]
    up_down_state_change_count: NotRequired[int]
    last_route_reachability_change: NotRequired[str]
    route_reachability_change_count: NotRequired[int]
    last_priority_change: NotRequired[str]
    last_weight_change: NotRequired[str]
    last_rloc_probe_sent: NotRequired[str]
    rtt_ms: NotRequired[int]
    affinity_ids: NotRequired[list[int]]


class CacheEntry(TypedDict):
    """Mapping cache flags, activity, and forwarding information."""

    uptime: NotRequired[str]
    expires: NotRequired[str]
    via: NotRequired[str]
    flags: NotRequired[list[str]]
    sgt: NotRequired[int]
    sgt_scope: NotRequired[str]
    negative_cache_entry: NotRequired[bool]
    action: NotRequired[str]
    sources: NotRequired[list[str]]
    state: NotRequired[str]
    last_modified: NotRequired[str]
    map_source: NotRequired[str]
    activity: NotRequired[str]
    packets_out: NotRequired[int]
    bytes_out: NotRequired[int]
    packets_out_ago: NotRequired[str]
    locators: NotRequired[dict[LocatorAddress, CacheLocator]]
    petrs: NotRequired[dict[LocatorAddress, CacheLocator]]


class MappingCache(TypedDict):
    """Reported cache size and the visible subset of EIDs."""

    entries: NotRequired[int]
    output_instance_id: NotRequired[str]
    prefixes: dict[Prefix, CacheEntry]


class ShowLispIpv6MapCacheResult(TypedDict):
    """Mapping caches by LISP router, IID, VRF, and address family."""

    routers: dict[
        RouterId, dict[InstanceId, dict[VrfName, dict[AddressFamily, MappingCache]]]
    ]


_HEADER = rf"LISP (?P<family>\S+) Mapping Cache for {SCOPE}, (?P<count>.+) entries"
_ENTRY = re.compile(
    rf"({PREFIX}), uptime: (?P<uptime>\S+), expires: (?P<expires>\S+), "
    r"via (?P<via>[^,]+)(?:, (?P<flags>.+))?"
)
_ENTRY_FIELDS = (
    r"SGT: (?P<sgt>\S+), (?P<sgt_scope>.+)",
    r"(?:(?P<negative_cache_entry>Negative cache entry), )?action: (?P<action>.+)",
    r"Sources: (?P<sources>.+)",
    r"State: (?P<state>.+), last modified: (?P<last_modified>\S+), "
    r"map-source: (?P<map_source>\S+)",
    r"(?P<activity>[^,]+), Packets out: (?P<packets_out>\S+)"
    r"\((?P<bytes_out>\S+) bytes\) \(~ (?P<packets_out_ago>\S+) ago\)",
)
_TABLE = re.compile(r"(Locator|PETR) Uptime State Pri/Wgt Encap-IID( Metric)?")
_LOCATOR = (
    rf"({ADDRESS}) (?P<uptime>\S+) (?P<state>\S+) {PREFERENCE} (?P<encap_iid>\S+)"
)
_LOCATOR_FIELDS = (
    r"Last up-down state change: (?P<last_up_down_state_change>\S+), "
    r"state change count: (?P<up_down_state_change_count>\S+)",
    r"Last route reachability change: (?P<last_route_reachability_change>\S+), "
    r"state change count: (?P<route_reachability_change_count>\S+)",
    r"Last priority / weight change: "
    rf"(?P<last_priority_change>{PLACEHOLDER}|[^/]+)/(?P<last_weight_change>{PLACEHOLDER}|[^/]+)",
    r"RLOC-probing loc-status algorithm:",
    r"Last RLOC-probe sent: (?P<last_rloc_probe_sent>\S+)"
    rf"(?: \(rtt (?:(?P<rtt_ms>\S+)ms|{PLACEHOLDER})\))?",
    r"Affinity-id: (?P<affinity_ids>.+)",
)


def _locators(rows: list[str], metric: bool) -> dict[str, CacheLocator]:
    pattern = re.compile(_LOCATOR + (r" (?P<metric>\S+)" if metric else ""))
    result: dict[str, CacheLocator] = {}
    for match, details in blocks(rows, pattern):
        data = values(match, numbers=("priority", "weight", "metric"))
        data.update(
            fields(
                details,
                _LOCATOR_FIELDS,
                numbers=(
                    "up_down_state_change_count",
                    "route_reachability_change_count",
                    "rtt_ms",
                ),
            )
        )
        if "affinity_ids" in data:
            ids = str(data["affinity_ids"])
            data["affinity_ids"] = affinity_ids(ids, f"Affinity-id: {ids}")
        add(result, match[1], cast(CacheLocator, data), match[0])
    return result


def _entry(header: re.Match[str], body: list[str]) -> CacheEntry:
    data = values(header, lists=("flags",))
    start = next((i for i, row in enumerate(body) if _TABLE.fullmatch(row)), len(body))
    data.update(
        fields(
            body[:start],
            _ENTRY_FIELDS,
            numbers=("sgt", "packets_out", "bytes_out"),
            lists=("sources",),
        )
    )
    if "negative_cache_entry" in data:
        data["negative_cache_entry"] = True
    if start < len(body):
        table_header = match_row(_TABLE.pattern, body[start])
        key = "locators" if table_header[1] == "Locator" else "petrs"
        data[key] = _locators(body[start + 1 :], bool(table_header[2]))
    return cast(CacheEntry, data)


@register(
    OS.CISCO_IOSXE,
    EID + " ipv6 map-cache",
    doc_template=EID_DOC + " ipv6 map-cache",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vrf (?P<vrf>[^|\s]+) ipv6 map-cache " + PREFIX_ARGUMENT,
    doc_template="show lisp eid-table vrf <vrf> ipv6 map-cache <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + r" ipv6 map-cache(?: " + PREFIX_ARGUMENT + ")?",
    doc_template=INSTANCE_DOC + " ipv6 map-cache [<prefix>]",
)
class ShowLispIpv6MapCacheParser(
    BaseParser[ShowLispIpv6MapCacheResult, "ShowLispIpv6MapCacheResultWithNulls"]
):
    """Read LISP IPv6 map-cache reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6MapCacheResult:
        """Group the reported prefixes by LISP router, instance ID, and VRF."""
        result = ShowLispIpv6MapCacheResult(routers={})
        for router, iid, rows in sections(output, _HEADER):
            if not rows:
                raise ValueError(f"Missing mapping cache for IID {iid}")
            header = match_row(_HEADER, rows[0])
            if router and router != header["router"]:
                raise ValueError(f"Conflicting LISP router: {rows[0]}")
            cache = MappingCache(prefixes={})
            count = counter_value(header["count"], header[0])
            if count is not None:
                cache["entries"] = count
            if iid:
                cache["output_instance_id"] = iid
            for match, body in (
                blocks(rows[1:], _ENTRY) if len(rows) > 1 or count != 0 else ()
            ):
                add(cache["prefixes"], match[1], _entry(match, body), match[0])
            instances = result["routers"].setdefault(header["router"], {})
            vrfs = instances.setdefault(header["iid"], {})
            families = vrfs.setdefault(header["vrf"], {})
            add(families, header["family"], cache, header[0])
        return result
