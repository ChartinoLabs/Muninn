"""Parse IOS-XE LISP ethernet map-cache output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import CELL, add, blocks, is_placeholder
from muninn.parsers.iosxe._lisp_instances import (
    ADDRESS,
    EID_PREFIX,
    INSTANCE,
    LOCATOR,
    MAC_DISABLED,
    PRIORITY_WEIGHT,
    ROUTER_INSTANCE,
    VLAN,
    EidPrefix,
    InstanceId,
    Locator,
    RouterId,
    check_scope,
    read_values,
    sections,
    table_rows,
)
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_map_cache import (
        ShowLispEthernetMapCacheResultWithNulls,
    )


class CacheLocator(TypedDict):
    """Locator row with optional change history and probe results."""

    uptime: NotRequired[str]
    state: NotRequired[str]
    priority: NotRequired[int]
    weight: NotRequired[int]
    encap_iid: NotRequired[int]
    last_up_down_state_change: NotRequired[str]
    up_down_state_change_count: NotRequired[int]
    last_route_reachability_change: NotRequired[str]
    route_reachability_change_count: NotRequired[int]
    last_priority_change: NotRequired[str]
    last_weight_change: NotRequired[str]
    last_rloc_probe_sent: NotRequired[str]
    rtt_ms: NotRequired[int]


class Mapping(TypedDict):
    """Cache entry for a MAC or IP prefix."""

    uptime: NotRequired[str]
    expires: NotRequired[str]
    via: NotRequired[str]
    status: NotRequired[str]
    local_to_site: NotRequired[bool]
    sources: NotRequired[str]
    state: NotRequired[str]
    last_modified: NotRequired[str]
    map_source: NotRequired[str]
    activity: NotRequired[str]
    packets_out: NotRequired[int]
    bytes_out: NotRequired[int]
    counters_accurate: NotRequired[bool]
    counters_age_approx: NotRequired[str]
    encapsulating_dynamic_eid_traffic: NotRequired[bool]
    locators: NotRequired[dict[Locator, CacheLocator]]


class MappingCache(TypedDict):
    """EID table and reported cache size for one address family."""

    vlan: NotRequired[int]
    entries: NotRequired[int]
    prefixes: dict[EidPrefix, Mapping]


class CacheInstance(TypedDict):
    """Per-instance cache data or the CLI diagnostic for this IID."""

    address_families: NotRequired[dict[AddressFamily, MappingCache]]
    message: NotRequired[str]


class ShowLispEthernetMapCacheResult(TypedDict):
    """Caches grouped by router when printed, otherwise directly by instance."""

    routers: NotRequired[dict[RouterId, dict[InstanceId, CacheInstance]]]
    instances: NotRequired[dict[InstanceId, CacheInstance]]


_ADDRESS = rf"(?P<prefix>{ADDRESS}(?:/\d+)?)"
_CACHE = re.compile(
    r"LISP (\S+) Mapping Cache for (?:LISP (\d+) )?EID-table "
    rf"(?:Vlan ({NUMBER})|{PLACEHOLDER}) \(IID (\d+)\), ({NUMBER}) entries"
)
_PREFIX = rf"({ADDRESS}/\d+), (uptime: .+)"
_FIELDS = (
    r"uptime: (?P<uptime>[^,]+), expires: (?P<expires>[^,]+), "
    r"via (?P<via>[^,]+), (?P<status>[^,]+)",
    r"Sources: (?P<sources>.+)",
    r"State: (?P<state>[^,]+), last modified: (?P<last_modified>[^,]+), "
    r"map-source: (?P<map_source>.+)",
    rf"(?P<activity>[^,]+), Packets out: (?P<packets_out>{NUMBER})"
    rf"\((?P<bytes_out>{NUMBER}) bytes\)(?:, counters are not accurate"
    r"(?: \(~ (?P<counters_age_approx>\S+) ago\))?)?",
)
_LOCATOR = (
    rf"({ADDRESS})\s+(?P<uptime>{CELL})\s+(?P<state>{CELL})\s+"
    rf"{PRIORITY_WEIGHT}(?:\s+(?P<encap_iid>{NUMBER}))?"
)
_CHANGES = (
    r"Last up-down state change:\s+(?P<last_up_down_state_change>[^,]+), "
    r"state change count: (?P<up_down_state_change_count>.+)",
    r"Last route reachability change:\s+(?P<last_route_reachability_change>[^,]+), "
    r"state change count: (?P<route_reachability_change_count>.+)",
    r"Last priority / weight change:\s+"
    rf"(?P<last_priority_change>{PLACEHOLDER}|[^\s/]+)/"
    rf"(?P<last_weight_change>{PLACEHOLDER}|[^\s/]+)",
    r"RLOC-probing loc-status algorithm:",
    rf"Last RLOC-probe sent:\s+(?P<last_rloc_probe_sent>{CELL})"
    rf"(?: \(rtt (?:(?P<rtt_ms>{NUMBER})ms|{PLACEHOLDER})\))?",
)
_COUNTS = {
    "priority",
    "weight",
    "encap_iid",
    "up_down_state_change_count",
    "route_reachability_change_count",
    "rtt_ms",
}


def _locators(header: str, lines: list[str]) -> dict[str, CacheLocator]:
    locators: dict[str, CacheLocator] = {}
    for row, history in blocks(list(table_rows(header, lines)), _LOCATOR):
        fields: dict[str, object] = {}
        read_values(fields, row[0], (_LOCATOR,), _COUNTS)
        for line in history:
            read_values(fields, line, _CHANGES, _COUNTS)
        add(locators, row[1], cast(CacheLocator, fields), row[0])
    return locators


def _mapping(header: re.Match[str], lines: list[str]) -> Mapping:
    fields: dict[str, object] = {}
    detail = header[2]
    if detail.endswith(", local-to-site"):
        fields["local_to_site"] = True
        detail = detail.removesuffix(", local-to-site")
    read_values(fields, detail, _FIELDS, set())
    for index, line in enumerate(lines):
        if " ".join(line.split()) == "Locator Uptime State Pri/Wgt Encap-IID":
            fields["locators"] = _locators(line, lines[index + 1 :])
            break
        if line == "Encapsulating dynamic-EID traffic":
            add(fields, "encapsulating_dynamic_eid_traffic", True, line)
        else:
            read_values(fields, line, _FIELDS, {"packets_out", "bytes_out"})
            if ", counters are not accurate" in line:
                add(fields, "counters_accurate", False, line)
    return cast(Mapping, fields)


def _cache(header: re.Match[str], lines: list[str]) -> MappingCache:
    cache = MappingCache(prefixes={})
    if not is_placeholder(header[5]):
        cache["entries"] = int(header[5])
    if header[3] and not is_placeholder(header[3]):
        cache["vlan"] = int(header[3])
    for prefix, body in blocks(lines, _PREFIX):
        add(cache["prefixes"], prefix[1], _mapping(prefix, body), prefix[0])
    if cache.get("entries") and not cache["prefixes"]:
        raise ValueError(f"Missing cache entries: {header[0]}")
    return cache


def _section(
    result: ShowLispEthernetMapCacheResult,
    router: str | None,
    iid: str | None,
    lines: list[str],
) -> None:
    line = lines[0]
    if header := _CACHE.fullmatch(line):
        check_scope(router, iid, header[2], header[4], line)
        router = router or header[2]
        iid = header[4]
    elif not (
        router
        and iid
        and len(lines) == 1
        and (
            line == MAC_DISABLED
            or re.fullmatch(r"% EID \S+ not found in cache\.", line)
        )
    ):
        raise ValueError(f"Invalid LISP cache section: {lines[:2]}")
    instances = (
        result.setdefault("routers", {}).setdefault(router, {})
        if router
        else result.setdefault("instances", {})
    )
    if header:
        instance = instances.setdefault(iid, {})
        add(
            instance.setdefault("address_families", {}),
            header[1],
            _cache(header, lines[1:]),
            line,
        )
    else:
        add(instances, iid, CacheInstance(message=line), line)


@register(
    OS.CISCO_IOSXE,
    rf"sh(?:ow)? lisp {ROUTER_INSTANCE} ethernet map-cache {EID_PREFIX}",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet map-cache <eid-prefix>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"sh(?:ow)? lisp {VLAN} ethernet map-cache {EID_PREFIX}",
    doc_template="show lisp eid-table vlan <vlan> ethernet map-cache <eid-prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {LOCATOR} ethernet map-cache {EID_PREFIX}",
    doc_template=(
        "show lisp locator-table <locator-table> ethernet map-cache <eid-prefix>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {ROUTER_INSTANCE} ethernet map-cache address-resolution {_ADDRESS}",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet map-cache address-resolution <prefix>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {LOCATOR} {INSTANCE} ethernet map-cache address-resolution {_ADDRESS}",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id"
        " <instance-id> ethernet map-cache address-resolution <prefix>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {ROUTER_INSTANCE}"
    rf" ethernet map-cache reverse-address-resolution(?: {_ADDRESS})?",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet map-cache reverse-address-resolution [<prefix>]"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"sh(?:ow)? lisp {LOCATOR} {INSTANCE}"
    rf" ethernet map-cache reverse-address-resolution(?: {_ADDRESS})?",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id"
        " <instance-id> ethernet map-cache reverse-address-resolution [<prefix>]"
    ),
)
class ShowLispEthernetMapCacheParser(
    BaseParser[
        ShowLispEthernetMapCacheResult, "ShowLispEthernetMapCacheResultWithNulls"
    ]
):
    """Parse LISP ethernet map-cache reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispEthernetMapCacheResult:
        """Read compact and detailed cache tables and wildcard diagnostics."""
        result = ShowLispEthernetMapCacheResult()
        for router, iid, lines in sections(output, heading=_CACHE.pattern):
            _section(result, router, iid, lines)
        return result
