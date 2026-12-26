"""Parse IOS-XE show lisp service <service> output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import (
    add,
    is_placeholder,
    read_fields,
)
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

from ._lisp_reports import SERVICE, router_id, sections
from ._lisp_tables import RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_service import ShowLispServiceResultWithNulls


class LocatorStatus(TypedDict, total=False):
    """Probe settings and minimum RLOC masks."""

    rloc_probe_algorithm: str
    rloc_probe_on_route_change: str
    rloc_probe_on_member_change: str
    lsb_reports: str
    route_change_reason: str
    minimum_mask_lengths: dict[AddressFamily, str]


class MapCache(TypedDict, total=False):
    """Map-cache limits and persistence."""

    limit: int
    activity_check_period_seconds: int
    persistent: str


class Database(TypedDict, total=False):
    """Database mapping settings."""

    dynamic_database_mapping_limit: int


class Service(TypedDict, total=False):
    """Service information applicable to all EID instances."""

    locator_table: str
    itr: str
    etr: str
    pitr: str
    pitr_rlocs: list[str]
    petr: str
    nat_rtr: str
    mobility_first_hop_router: str
    map_server: str
    map_resolver: str
    mr_use_petr: str
    first_packet_petr: str
    multiple_ip_per_mac_support: str
    ddt: str
    multicast_flood_access_tunnel: str
    publication_subscription_eid: str
    publication_subscription: str
    publishers: list[str]
    itr_map_resolvers: list[str]
    etr_map_servers: list[str]
    xtr_id: str
    site_id: str
    itr_local_rloc_last_resort: str
    itr_proxy_etr_rlocs: list[str]
    itr_smr: str
    max_smrs_per_map_cache_entry: int
    multiple_smr_suppression_time_seconds: int
    etr_accept_mapping_data: str
    etr_verify: str
    etr_map_cache_ttl: str
    locator_status_algorithms: LocatorStatus
    map_cache: MapCache
    database: Database


class ShowLispServiceResult(TypedDict):
    """Service settings by router LISP ID."""

    routers: dict[RouterId, Service]


_LABELS = {
    "Locator table": "locator_table",
    "Ingress Tunnel Router (ITR)": "itr",
    "Egress Tunnel Router (ETR)": "etr",
    "Proxy-ITR Router (PITR)": "pitr",
    "Proxy-ETR Router (PETR)": "petr",
    "NAT-traversal Router (NAT-RTR)": "nat_rtr",
    "Mobility First-Hop Router": "mobility_first_hop_router",
    "Map Server (MS)": "map_server",
    "Map Resolver (MR)": "map_resolver",
    "Mr-use-petr": "mr_use_petr",
    "First-Packet pETR": "first_packet_petr",
    "Multiple IP per MAC support": "multiple_ip_per_mac_support",
    "Delegated Database Tree (DDT)": "ddt",
    "Multicast Flood Access-Tunnel": "multicast_flood_access_tunnel",
    "Publication-Subscription-EID": "publication_subscription_eid",
    "Publication-Subscription": "publication_subscription",
    "Publisher(s)": "publishers",
    "ITR Map-Resolver(s)": "itr_map_resolvers",
    "ETR Map-Server(s)": "etr_map_servers",
    "xTR-ID": "xtr_id",
    "site-ID": "site_id",
    "ITR local RLOC (last resort)": "itr_local_rloc_last_resort",
    "ITR use proxy ETR RLOC(Encap IID)": "itr_proxy_etr_rlocs",
    "ITR Solicit Map Request (SMR)": "itr_smr",
    "Max SMRs per map-cache entry": "max_smrs_per_map_cache_entry",
    "Multiple SMR suppression time": "multiple_smr_suppression_time_seconds",
    "ETR accept mapping data": "etr_accept_mapping_data",
    "ETR map-cache TTL": "etr_map_cache_ttl",
}
_SECTIONS = {
    "Locator Status Algorithms:": (
        "locator_status_algorithms",
        {
            "RLOC-probe algorithm": "rloc_probe_algorithm",
            "RLOC-probe on route change": "rloc_probe_on_route_change",
            "RLOC-probe on member change": "rloc_probe_on_member_change",
            "LSB reports": "lsb_reports",
        },
    ),
    "Map-cache:": (
        "map_cache",
        {
            "Map-cache limit": "limit",
            "Map-cache activity check period": "activity_check_period_seconds",
            "Persistent map-cache": "persistent",
        },
    ),
    "Database:": (
        "database",
        {"Dynamic database mapping limit": "dynamic_database_mapping_limit"},
    ),
}
_UNITS = {
    "max_smrs_per_map_cache_entry": "more specifics",
    "multiple_smr_suppression_time_seconds": "secs",
    "activity_check_period_seconds": "secs",
}
_NUMBERS = set(_UNITS) | {"limit", "dynamic_database_mapping_limit"}
_LISTS = {"publishers", "itr_map_resolvers", "etr_map_servers", "itr_proxy_etr_rlocs"}
_MASK = re.compile(rf"(\S+) RLOC minimum mask length:\s+(/\d+|{PLACEHOLDER})")


def _store(fields: dict[str, object], key: str, value: str | int, line: str) -> None:
    if key in _LISTS:
        addresses = [] if value == "*** NOT FOUND ***" else str(value).split(", ")
        add(fields, key, addresses, line)
        return
    if value in {"*** NOT FOUND ***", "unspecified"}:
        return
    if key == "pitr":
        value, sep, rlocs = str(value).partition(" RLOCs: ")
        if sep and not is_placeholder(rlocs):
            add(fields, "pitr_rlocs", rlocs.split(", "), line)
    elif key == "etr_accept_mapping_data":
        value, sep, verify = str(value).removesuffix(", verify").partition(", verify ")
        if sep and not is_placeholder(verify):
            add(fields, "etr_verify", verify, line)
    elif key == "rloc_probe_on_route_change":
        value, sep, reason = str(value).partition(" (")
        if sep:
            add(fields, "route_change_reason", reason.removesuffix(")"), line)
    if not is_placeholder(str(value)):
        add(fields, key, value, line)


def _settings(rows: list[str]) -> Service:
    service: dict[str, object] = {}
    current = service
    name = ""
    labels = _LABELS
    previous = ""
    for line in rows:
        if previous in _LISTS and re.fullmatch(IP_ADDRESS, line):
            cast(list[str], service[previous]).append(line)
            continue
        previous = ""
        if line in _SECTIONS:
            name, labels = _SECTIONS[line]
            current = {}
            add(service, name, current, line)
        elif name == "locator_status_algorithms" and (mask := _MASK.fullmatch(line)):
            if not is_placeholder(mask[2]):
                status = cast(LocatorStatus, current)
                add(
                    status.setdefault("minimum_mask_lengths", {}),
                    mask[1],
                    mask[2],
                    line,
                )
        else:
            fields = read_fields([line], labels, _NUMBERS, units=_UNITS, strict=True)
            for key, value in fields.items():
                _store(current, key, value, line)
                previous = key
    return cast(Service, service)


@register(
    OS.CISCO_IOSXE,
    rf"show lisp service {SERVICE}",
    doc_template="show lisp service <service>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+|all) service {SERVICE}",
    doc_template="show lisp <lisp-id> service <service>",
)
class ShowLispServiceParser(
    BaseParser[ShowLispServiceResult, "ShowLispServiceResultWithNulls"]
):
    """Parse show lisp service <service> output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispServiceResult:
        """Collect router roles, locator lists, algorithms, and limits."""
        routers: dict[str, Service] = {}
        for banner, _, rows in sections(
            output, "Information applicable to all EID instances:"
        ):
            if (
                len(rows) < 3
                or rows[0] != "Information applicable to all EID instances:"
            ):
                raise ValueError(f"Missing LISP service information: {rows[:2]}")
            router = router_id(banner, rows[1].strip())
            add(
                routers, router, _settings([line.strip() for line in rows[2:]]), rows[1]
            )
        return {"routers": routers}
