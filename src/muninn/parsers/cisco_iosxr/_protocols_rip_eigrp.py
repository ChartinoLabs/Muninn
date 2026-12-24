"""Read the RIP and EIGRP sections of IOS-XR show protocols afi-all all."""

from typing import Annotated, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.utils import canonical_interface_name

MetricWeight = Annotated[str, SchemaDoc("EIGRP metric weight, such as K1.")]


class RipVrf(TypedDict):
    """RIP interface, route and path counts for one VRF."""

    active: str
    interfaces_configured: int
    interfaces_active: int
    routes: int
    paths: int
    updates_seconds: int


class RipFamily(TypedDict, total=False):
    """RIP totals for one address family."""

    vrfs_configured: int
    vrfs_active: int
    routes_allocated: int
    paths_allocated: int
    oom_state: str
    udp_socket_descriptor: int
    vrfs: dict[VrfName, RipVrf]


class Rip(TypedDict, total=False):
    """RIP address families."""

    address_families: dict[AddressFamily, RipFamily]


class EigrpFamily(TypedDict, total=False):
    """EIGRP settings for one address family."""

    default_networks_outgoing_updates: str
    default_networks_incoming_updates: str
    internal_distance: int
    external_distance: int
    maximum_paths: int
    metric_weights: dict[MetricWeight, int]
    metric_rib_scale: int
    metric_version: str
    maximum_hopcount: int
    maximum_metric_variance: int
    nsf: str
    nsf_route_hold_seconds: int
    nsf_signal_seconds: int
    nsf_converge_seconds: int
    time_since_last_restart: str
    sia_active_seconds: int
    interfaces: list[str]


class Eigrp(TypedDict):
    """EIGRP instance."""

    default_context_as: int
    router_id: str
    address_families: NotRequired[dict[AddressFamily, EigrpFamily]]


# Each group name is the result field.
_RIP_ROWS = (
    r"(?P<vrfs_configured>\d+) VRFs \(including default\) configured, "
    r"(?P<vrfs_active>\d+) active",
    r"(?P<routes_allocated>\d+) routes, (?P<paths_allocated>\d+) paths "
    r"have been allocated",
    r'Current OOM state is "(?P<oom_state>[^"]+)"',
    r"UDP socket descriptor is (?P<udp_socket_descriptor>\d+)",
)
_EIGRP_ROWS = (
    r"Default networks (?P<default_networks_outgoing_updates>.+) in outgoing updates",
    r"Default networks (?P<default_networks_incoming_updates>.+) from incoming updates",
    r"Distance: internal (?P<internal_distance>\d+), "
    r"external (?P<external_distance>\d+)",
    r"Maximum paths: (?P<maximum_paths>\d+)",
    r"EIGRP metric weight (?P<metric_weights>K\d=\d+(?:, K\d=\d+)*)",
    r"EIGRP metric rib scale (?P<metric_rib_scale>\d+)",
    r"EIGRP metric version (?P<metric_version>.+)",
    r"EIGRP maximum hopcount (?P<maximum_hopcount>\d+)",
    r"EIGRP maximum metric variance (?P<maximum_metric_variance>\d+)",
    r"EIGRP NSF: (?P<nsf>.+)",
    r"NSF-aware route hold timer is (?P<nsf_route_hold_seconds>\d+)s",
    r"NSF signal timer is (?P<nsf_signal_seconds>\d+)s",
    r"NSF converge timer is (?P<nsf_converge_seconds>\d+)s",
    r"Time since last restart is (?P<time_since_last_restart>.+)",
    r"SIA Active timer is (?P<sia_active_seconds>\d+)s",
)


def _properties(lines: Lines, patterns: tuple[str, ...]) -> dict[str, object]:
    fields: dict[str, object] = {}
    while row := next((m for p in patterns if (m := lines.take(p))), None):
        for field, value in row.groupdict().items():
            check_new(fields, field, row[0])
            fields[field] = int(value) if value.isdigit() else value
    return fields


def read_interfaces(lines: Lines) -> list[str]:
    """Read one interface name per line."""
    interfaces: list[str] = []
    while row := lines.take(INTERFACE_NAME):
        name = canonical_interface_name(row[0], os=OS.CISCO_IOSXR)
        if name in interfaces:
            raise ValueError(row[0])
        interfaces.append(name)
    return interfaces


def _rip_family(lines: Lines) -> RipFamily:
    family = cast(RipFamily, _properties(lines, _RIP_ROWS))
    if lines.take(r"VRF\s+Active\s+If-config\s+If-active\s+Routes\s+Paths\s+Updates"):
        vrfs: dict[str, RipVrf] = {}
        while row := lines.take(
            r"(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)s"
        ):
            check_new(vrfs, row[1], row[0])
            vrfs[row[1]] = RipVrf(
                active=row[2],
                interfaces_configured=int(row[3]),
                interfaces_active=int(row[4]),
                routes=int(row[5]),
                paths=int(row[6]),
                updates_seconds=int(row[7]),
            )
        if vrfs:
            family["vrfs"] = vrfs
    return family


def read_rip(lines: Lines) -> Rip:
    """Read the address families under the RIP heading."""
    result: Rip = {}
    while header := lines.take(r"Address Family: (\S+)"):
        families = result.setdefault("address_families", {})
        check_new(families, header[1], header[0])
        families[header[1]] = _rip_family(lines)
    return result


def _eigrp_family(lines: Lines) -> EigrpFamily:
    fields = _properties(lines, _EIGRP_ROWS)
    if weights := fields.get("metric_weights"):
        pairs = (pair.split("=") for pair in str(weights).split(", "))
        fields["metric_weights"] = {name: int(value) for name, value in pairs}
    family = cast(EigrpFamily, fields)
    if lines.take("Interfaces:") and (interfaces := read_interfaces(lines)):
        family["interfaces"] = interfaces
    return family


def read_eigrp(lines: Lines) -> Eigrp:
    """Read the default context and address families of one instance."""
    context = lines.require(rf"Default context AS: (\d+), Router ID: ({IPV4_ADDRESS})")
    result = Eigrp(default_context_as=int(context[1]), router_id=context[2])
    while header := lines.take(r"Address Family: (\S+)"):
        families = result.setdefault("address_families", {})
        check_new(families, header[1], header[0])
        families[header[1]] = _eigrp_family(lines)
    return result
