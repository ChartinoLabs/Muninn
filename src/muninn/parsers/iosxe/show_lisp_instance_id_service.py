"""Parse IOS-XE LISP instance service output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, SchemaDoc, VlanId, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, read_fields
from ._lisp_reports import NAME, SERVICE, match_row
from ._lisp_tables import InstanceId, MapServer, RouterId, lisp_lines, router_banner
from ._security import IP_ADDRESS, NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_instance_id_service import (
        ShowLispInstanceIdServiceResultWithNulls,
    )


Resolver = Annotated[str, SchemaDoc("ITR map-resolver address.")]
PublisherAddress = Annotated[str, SchemaDoc("Publisher address.")]
DatabaseType = Annotated[str, SchemaDoc("Database mapping type.")]


class Server(TypedDict):
    """Map-server domain and last registration."""

    domain_id: NotRequired[str]
    last_map_reg_sent: NotRequired[str]
    transport: NotRequired[str]


class ResolverState(TypedDict):
    """Prefix list and reachability warning printed next to a resolver."""

    prefix_list: NotRequired[str]
    reachable: NotRequired[bool]


class SourceLocator(TypedDict):
    """Address, when shown, of a global top source interface."""

    address: NotRequired[str]


class LocatorStatus(TypedDict):
    """Probing and locator status settings."""

    rloc_probe_algorithm: NotRequired[str]
    rloc_probe_on_route_change: NotRequired[str]
    route_change_reason: NotRequired[str]
    rloc_probe_on_member_change: NotRequired[str]
    lsb_reports: NotRequired[str]
    minimum_mask_lengths: NotRequired[dict[AddressFamily, str]]


class MapCache(TypedDict):
    """Map-cache usage, limits, and settings."""

    static_mappings_configured: NotRequired[int]
    size: NotRequired[int]
    limit: NotRequired[int]
    imported_route_count: NotRequired[int]
    imported_route_limit: NotRequired[int]
    activity_check_period_seconds: NotRequired[int]
    signal_suppress: NotRequired[str]
    conservative_allocation: NotRequired[str]
    fib_updates: NotRequired[str]
    persistent: NotRequired[str]
    activity_tracking: NotRequired[str]


class Usage(TypedDict):
    """Reported size and optional limit."""

    size: NotRequired[int]
    limit: NotRequired[int]


class Database(TypedDict):
    """Database mapping totals and usage by type."""

    total_mapping_size: NotRequired[int]
    mappings: NotRequired[dict[DatabaseType, Usage]]
    inactive_deconfig_away_size: NotRequired[int]


class Exports(TypedDict):
    """Entries exported to each destination."""

    map_cache: NotRequired[int]
    rib: NotRequired[int]
    database: NotRequired[int]
    preserve_priority: NotRequired[str]
    prefix_list: NotRequired[int]
    cts: NotRequired[int]


class Service(TypedDict):
    """Tunnel roles, registrations, and service tables."""

    ethernet_fast_detection: NotRequired[str]
    itr: NotRequired[str]
    etr: NotRequired[str]
    pitr: NotRequired[str]
    pitr_rlocs: NotRequired[list[str]]
    petr: NotRequired[str]
    nat_rtr: NotRequired[str]
    mobility_first_hop_router: NotRequired[str]
    map_server: NotRequired[str]
    map_resolver: NotRequired[str]
    mr_use_petr: NotRequired[str]
    mr_use_petr_locator_set_name: NotRequired[str]
    first_packet_petr: NotRequired[str]
    multiple_ip_per_mac_support: NotRequired[str]
    ddt: NotRequired[str]
    multicast_flood_access_tunnel: NotRequired[str]
    publication_subscription: NotRequired[str]
    publication_subscription_eid: NotRequired[str]
    publishers: NotRequired[list[str]]
    publisher_warnings: NotRequired[dict[PublisherAddress, str]]
    preserve_priority: NotRequired[str]
    affinity_id_default_etr: NotRequired[str]
    affinity_id_dc_other: NotRequired[str]
    site_registration_limit: NotRequired[int]
    sgt: NotRequired[str]
    map_request_source: NotRequired[str]
    itr_map_resolvers: NotRequired[dict[Resolver, ResolverState]]
    etr_map_servers: NotRequired[dict[MapServer, Server]]
    xtr_id: NotRequired[str]
    site_id: NotRequired[str]
    itr_local_rloc_last_resort: NotRequired[str]
    itr_proxy_etr_rlocs: NotRequired[list[str]]
    itr_smr: NotRequired[str]
    max_smrs_per_map_cache_entry: NotRequired[int]
    multiple_smr_suppression_time_seconds: NotRequired[int]
    etr_accept_mapping_data: NotRequired[str]
    etr_verify: NotRequired[str]
    etr_map_cache_ttl: NotRequired[str]
    locator_status_algorithms: NotRequired[LocatorStatus]
    map_cache: NotRequired[MapCache]
    global_top_source_locators: NotRequired[dict[InterfaceName, SourceLocator]]
    database: NotRequired[Database]
    publication_exports: NotRequired[Exports]
    site_registration_exports: NotRequired[Exports]
    config_propagation_exports: NotRequired[Exports]
    encapsulation_type: NotRequired[str]


class Instance(TypedDict):
    """Locator table and EID table scope of the service."""

    locator_table: str
    vrfs: NotRequired[dict[VrfName, Service]]
    vlans: NotRequired[dict[VlanId, Service]]
    service: NotRequired[Service]


class ShowLispInstanceIdServiceResult(TypedDict):
    """Services by router and instance ID."""

    routers: dict[RouterId, dict[InstanceId, Instance]]


_ROLES = {
    "Ethernet Fast Detection": "ethernet_fast_detection",
    "Ingress Tunnel Router (ITR)": "itr",
    "Egress Tunnel Router (ETR)": "etr",
    "Proxy-ITR Router (PITR)": "pitr",
    "Proxy-ETR Router (PETR)": "petr",
    "NAT-traversal Router (NAT-RTR)": "nat_rtr",
    "Mobility First-Hop Router": "mobility_first_hop_router",
    "Map Server (MS)": "map_server",
    "Map Resolver (MR)": "map_resolver",
    "Mr-use-petr": "mr_use_petr",
    "Mr-use-petr locator set name": "mr_use_petr_locator_set_name",
    "First-Packet pETR": "first_packet_petr",
    "Multiple IP per MAC support": "multiple_ip_per_mac_support",
    "Delegated Database Tree (DDT)": "ddt",
    "Multicast Flood Access-Tunnel": "multicast_flood_access_tunnel",
    "Publication-Subscription": "publication_subscription",
    "Publication-Subscription-EID": "publication_subscription_eid",
}


def _roles(lines: Lines) -> Service:
    fields = []
    while lines.next_line.partition(":")[0] in _ROLES:
        fields.append(lines.rows.popleft())
    service = cast(Service, read_fields(fields, _ROLES, set(), strict=True))
    if "pitr" in service and " RLOCs:" in service["pitr"]:
        service["pitr"], rlocs = service["pitr"].split(" RLOCs:", 1)
        service["pitr_rlocs"] = rlocs.strip().split(", ")
    if publishers := lines.value(r"Publisher\(s\):\s+(.+)"):
        _publishers(lines, service, publishers)
    if priority := lines.value(r"Preserve-Priority\s+(.+)"):
        service["preserve_priority"] = priority
    return service


def _publishers(lines: Lines, service: Service, first: str) -> None:
    if first == "*** NOT FOUND ***":
        service["publishers"] = []
        return
    pattern = rf"({IP_ADDRESS})(?:\s+\*\*\* (.+) \*\*\*)?"
    if not re.fullmatch(pattern, lines.next_line):
        service["publishers"] = first.split(", ")
        return
    addresses: list[str] = []
    row = match_row(pattern, first)
    while row:
        if row[1] in addresses:
            raise ValueError(f"Duplicate publisher: {row[0]}")
        addresses.append(row[1])
        if row[2]:
            service.setdefault("publisher_warnings", {})[row[1]] = row[2]
        row = lines.take(pattern)
    service["publishers"] = addresses


def _peer_rows(lines: Lines, heading: str, pattern: str) -> Iterator[re.Match[str]]:
    """Keep wrapped attributes with the resolver or server they follow."""
    current = heading + pattern
    row = lines.expect(current)
    while row:
        if lines.next_line.startswith(("prefix-list ", "domain-id ", "*** ", "(")):
            row = match_row(current, f"{row[0]} {lines.next_line}")
            lines.rows.popleft()
        yield row
        current = pattern
        row = lines.take(current)


def _resolvers(lines: Lines) -> dict[str, ResolverState]:
    entries: dict[str, ResolverState] = {}
    pattern = (
        rf"({IP_ADDRESS})(?:\s+prefix-list\s+({PLACEHOLDER}|\S+))?"
        r"(\s+\*\*\* not reachable \*\*\*)?"
    )
    for row in _peer_rows(lines, r"ITR Map-Resolver\(s\):\s+", pattern):
        entry: ResolverState = {}
        if has_value(row[2]):
            entry["prefix_list"] = row[2]
        if row[3]:
            entry["reachable"] = False
        add(entries, row[1], entry, row[0])
    return entries


def _servers(lines: Lines) -> dict[str, Server]:
    entries: dict[str, Server] = {}
    pattern = (
        rf"({IP_ADDRESS})(?:\s+domain-id(?:\s+({PLACEHOLDER}|[^\s()]+))?)?"
        r"(?:\s+\(([^,()]+)(?:, (\S+))?\))?"
    )
    heading = r"ETR Map-Server\(s\)(?: \(last map-reg sent\))?:\s+"
    for row in _peer_rows(lines, heading, pattern):
        server: Server = {}
        if has_value(row[2]):
            server["domain_id"] = row[2]
        if has_value(row[3]):
            server["last_map_reg_sent"] = row[3]
        if has_value(row[4]):
            server["transport"] = row[4]
        add(entries, row[1], server, row[0])
    return entries


def _affinity(lines: Lines, service: Service) -> None:
    if lines.take("Affinity-ID:"):
        if (default := lines.value(r"Default-etr:\s+(.+)")) and default != "UNSPEC":
            service["affinity_id_default_etr"] = default
        if (other := lines.value(r"DC / Other:\s+(.+)")) and other != "UNSPEC":
            service["affinity_id_dc_other"] = other


def _registration(lines: Lines, service: Service) -> None:
    _affinity(lines, service)
    if (limit := lines.number(r"Site Registration Limit:\s+(.+)")) is not None:
        service["site_registration_limit"] = limit
    if sgt := lines.value(r"SGT:\s+(.+)"):
        service["sgt"] = sgt
    if source := lines.value(r"Map-Request source:\s+(.+)"):
        service["map_request_source"] = source
    if lines.next_line.startswith("ITR Map-Resolver"):
        service["itr_map_resolvers"] = _resolvers(lines)
    if lines.next_line.startswith("ETR Map-Server"):
        service["etr_map_servers"] = _servers(lines)
    if xtr := lines.value(r"xTR-ID:\s+(.+)"):
        service["xtr_id"] = xtr
    if (site := lines.value(r"site-ID:\s+(.+)")) and site != "unspecified":
        service["site_id"] = site


def _tunnels(lines: Lines, service: Service) -> None:
    local = lines.value(r"ITR local RLOC \(last resort\):\s+(.+)")
    if local and local != "*** NOT FOUND ***":
        service["itr_local_rloc_last_resort"] = local
    if proxy := lines.value(r"ITR use proxy ETR RLOC\(Encap IID\):\s+(.+)"):
        service["itr_proxy_etr_rlocs"] = proxy.split(", ")
    if smr := lines.value(r"ITR Solicit Map Request \(SMR\):\s+(.+)"):
        service["itr_smr"] = smr
    if (
        maximum := lines.take(
            rf"Max SMRs per map-cache entry:\s+{NUMBER} more specifics"
        )
    ) and maximum[1]:
        service["max_smrs_per_map_cache_entry"] = int(maximum[1])
    if (
        seconds := lines.take(rf"Multiple SMR suppression time:\s+{NUMBER} secs")
    ) and seconds[1]:
        service["multiple_smr_suppression_time_seconds"] = int(seconds[1])
    _mapping_data(lines, service)


def _mapping_data(lines: Lines, service: Service) -> None:
    if mapping := lines.take(r"ETR accept mapping data:\s+(.+), verify (.+)"):
        if has_value(mapping[1]):
            service["etr_accept_mapping_data"] = mapping[1]
        if has_value(mapping[2]):
            service["etr_verify"] = mapping[2]
    if ttl := lines.value(r"ETR map-cache TTL:\s+(.+)"):
        service["etr_map_cache_ttl"] = ttl


def _status(lines: Lines) -> LocatorStatus:
    status: LocatorStatus = {}
    if algorithm := lines.value(r"RLOC-probe algorithm:\s+(.+)"):
        status["rloc_probe_algorithm"] = algorithm
    if change := lines.take(r"RLOC-probe on route change:\s+(.+?)(?: \((.+)\))?"):
        if has_value(change[1]):
            status["rloc_probe_on_route_change"] = change[1]
        if change[2]:
            status["route_change_reason"] = change[2]
    if member := lines.value(r"RLOC-probe on member change:\s+(.+)"):
        status["rloc_probe_on_member_change"] = member
    if reports := lines.value(r"LSB reports:\s+(.+)"):
        status["lsb_reports"] = reports
    seen: set[str] = set()
    while mask := lines.take(
        rf"(\S+) RLOC minimum mask length:\s+(?:(/\d+)|{PLACEHOLDER})"
    ):
        if mask[1] in seen:
            raise ValueError(f"Duplicate mask length: {mask[0]}")
        seen.add(mask[1])
        if mask[2]:
            status.setdefault("minimum_mask_lengths", {})[mask[1]] = mask[2]
    return status


_CACHE = {
    "Map-cache signal suppress": "signal_suppress",
    "Conservative-allocation": "conservative_allocation",
    "Map-cache FIB updates": "fib_updates",
    "Persistent map-cache": "persistent",
    "Map-cache activity-tracking": "activity_tracking",
}


def _cache(lines: Lines) -> MapCache:
    cache: MapCache = {}
    if (static := lines.number(r"Static mappings configured:\s+(.+)")) is not None:
        cache["static_mappings_configured"] = static
    if size := lines.take(rf"Map-cache size/limit:\s+{NUMBER}/{NUMBER}"):
        if size[1]:
            cache["size"] = int(size[1])
        if size[2]:
            cache["limit"] = int(size[2])
    if routes := lines.take(rf"Imported route count/limit:\s+{NUMBER}/{NUMBER}"):
        if routes[1]:
            cache["imported_route_count"] = int(routes[1])
        if routes[2]:
            cache["imported_route_limit"] = int(routes[2])
    if (
        period := lines.take(rf"Map-cache activity check period:\s+{NUMBER} secs")
    ) and period[1]:
        cache["activity_check_period_seconds"] = int(period[1])
    fields = []
    while lines.next_line.partition(":")[0] in _CACHE:
        fields.append(lines.rows.popleft())
    cache.update(cast(MapCache, read_fields(fields, _CACHE, set(), strict=True)))
    return cache


def _source_locators(lines: Lines) -> dict[str, SourceLocator]:
    locators: dict[str, SourceLocator] = {}
    pattern = rf"({INTERFACE_NAME})(?:\s+\(({IP_ADDRESS}|{PLACEHOLDER})\))?"
    while row := lines.client(pattern):
        interface = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        entry: SourceLocator = {}
        if has_value(row[2]):
            entry["address"] = row[2]
        add(locators, interface, entry, row[0])
    if not locators:
        raise ValueError(f"Expected source locator, got: {lines.next_line}")
    return locators


def _database(lines: Lines) -> Database:
    db: Database = {}
    if (total := lines.number(r"Total database mapping size:\s+(.+)")) is not None:
        db["total_mapping_size"] = total
    # Long labels end at the value column, as in "database siz0".
    while row := lines.take(
        rf"(\S+) database (?:size(?:/limit)?:\s+|siz)"
        rf"{NUMBER}(?:/{NUMBER})?"
    ):
        usage: Usage = {}
        if row[2]:
            usage["size"] = int(row[2])
        if row[3]:
            usage["limit"] = int(row[3])
        add(db.setdefault("mappings", {}), row[1], usage, row[0])
    if (
        inactive := lines.number(r"Inactive \(deconfig/away\) size:\s+(.+)")
    ) is not None:
        db["inactive_deconfig_away_size"] = inactive
    return db


def _exports(lines: Lines) -> Exports:
    labels = {
        "Map-cache": "map_cache",
        "RIB": "rib",
        "Database": "database",
        "Prefix-list": "prefix_list",
        "CTS": "cts",
    }
    fields = []
    priority = None
    while lines.next_line.partition(":")[0] in labels:
        row = lines.rows.popleft()
        if match := re.fullmatch(
            rf"(Database:\s+(?:\d+|{PLACEHOLDER})) \(Preserve-priority: (.+)\)", row
        ):
            row, priority = match.groups()
        fields.append(row)
    exports = cast(
        Exports, read_fields(fields, labels, set(labels.values()), strict=True)
    )
    if priority and has_value(priority):
        exports["preserve_priority"] = priority
    return exports


def _service(lines: Lines) -> Service:
    service = _roles(lines)
    _registration(lines, service)
    _tunnels(lines, service)
    if lines.take("Locator Status Algorithms:"):
        service["locator_status_algorithms"] = _status(lines)
    if lines.take("Map-cache:"):
        service["map_cache"] = _cache(lines)
    if lines.take("Global Top Source locator configuration:"):
        service["global_top_source_locators"] = _source_locators(lines)
    if lines.take("Database:"):
        service["database"] = _database(lines)
    if lines.take("Publication entries exported to:"):
        service["publication_exports"] = _exports(lines)
    if lines.take("Site-registe?ration entries exported to:"):
        service["site_registration_exports"] = _exports(lines)
    if lines.take(r"Publication \(Type - Config Propagation\) en"):
        service["config_propagation_exports"] = _exports(lines)
    if encap := lines.value(r"Encapsulation type:\s+(.+)"):
        service["encapsulation_type"] = encap
    return service


def _instance(lines: Lines, instances: dict[str, Instance], iid: str) -> None:
    locator = lines.expect(r"Locator table:\s+(\S+)")
    instance = instances.setdefault(iid, {"locator_table": locator[1]})
    if instance["locator_table"] != locator[1]:
        raise ValueError(f"Inconsistent locator table: {locator[0]}")
    table = lines.take(r"EID table:\s+(?:vrf (\S+)|Vlan (\d+)|N/A)")
    service = _service(lines)
    if table and table[1]:
        add(instance.setdefault("vrfs", {}), table[1], service, table[0])
    elif table and table[2]:
        add(instance.setdefault("vlans", {}), table[2], service, table[0])
    elif "service" in instance:
        raise ValueError(f"Duplicate service: instance-id {iid}")
    else:
        instance["service"] = service


@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+|\*) "
    rf"{SERVICE}",
    doc_template="show lisp instance-id <instance-id> <service>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp all instance-id (?P<instance_id>\d+|\*) "
    rf"{SERVICE}",
    doc_template="show lisp all instance-id <instance-id> <service>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) instance-id (?P<instance_id>\d+|\*) "
    rf"{SERVICE}",
    doc_template="show lisp <lisp-id> instance-id <instance-id> <service>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?P<locator_table>{NAME}) instance-id "
    r"(?P<instance_id>\d+|\*) "
    rf"{SERVICE}",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    r"<service>",
)
class ShowLispInstanceIdServiceParser(
    BaseParser[
        ShowLispInstanceIdServiceResult, "ShowLispInstanceIdServiceResultWithNulls"
    ]
):
    """Parse LISP instance service reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispInstanceIdServiceResult:
        """Read the reported LISP instance service."""
        lines = lisp_lines(output)
        result: ShowLispInstanceIdServiceResult = {"routers": {}}
        while lines.rows:
            banner = router_banner(lines)
            iid = lines.expect(r"Instance ID:\s+(\d+)")
            router = lines.expect(r"Router-lisp ID:\s+(\d+)")
            if banner and banner != router[1]:
                raise ValueError(f"Inconsistent router: {router[0]}")
            _instance(lines, result["routers"].setdefault(router[1], {}), iid[1])
        return result
