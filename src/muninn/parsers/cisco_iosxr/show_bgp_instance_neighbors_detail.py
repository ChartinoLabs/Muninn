"""Parse IOS-XR show bgp instance <instance> all all neighbors [<neighbor>] detail."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress
from muninn.tags import ParserTag

from ._cli_lines import check_new, fields
from ._igp_lines import Lines
from ._system_tables import integers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_instance_neighbors_detail import (
        ShowBgpInstanceNeighborsDetailResultWithNulls,
    )


class Family(TypedDict, total=False):
    """Policy, negotiated capabilities, and prefix counters for a family."""

    neighbor_version: int
    update_group: str
    filter_group: str
    refresh_status: str
    graceful_restart_capability: str
    local_restart_time_seconds: int
    rib_purge_time_seconds: int
    max_stalepath_time_seconds: int
    extended_nexthop_encoding: str
    route_refresh_received: int
    route_refresh_sent: int
    inbound_policy: str
    outbound_policy: str
    accepted_prefixes: int
    bestpaths: int
    exact_prefixes_denied: int
    cumulative_prefixes_denied: int
    prefixes_advertised: int
    prefixes_suppressed: int
    prefixes_withdrawn: int
    max_prefixes_allowed: int
    warning_threshold_percent: int
    restart_interval_minutes: int
    aigp: str
    eor_received_during_read_only: bool
    last_ack_version: int
    last_synced_ack_version: int
    outstanding_version_objects: int
    max_version_objects: int
    refresh_version_objects: int
    additional_paths_operation: str
    send_multicast_attributes: bool
    local_label_safi: str


class Write(TypedDict, total=False):
    """Time since a write and its attempted and written counts."""

    time: str
    attempted: int
    written: int


class Capabilities(TypedDict, total=False):
    """Capabilities exchanged with the peer."""

    route_refresh: str
    graceful_restart_awareness: str
    four_byte_as: str
    address_families: dict[AddressFamily, str]


class Neighbor(TypedDict, total=False):
    """Session state, timers, messages, and optional connection details."""

    remote_as: str
    local_as: str
    local_as_options: list[str]
    link_type: str
    router_id: str
    state: str
    up_time: str
    nsr_state: str
    bfd: str
    bfd_state: str
    bfd_min_interval: int
    bfd_multiplier: int
    bfd_discriminator: int
    last_read: str
    last_read_before_reset: str
    hold_time_seconds: int
    keepalive_interval_seconds: int
    configured_hold_time: int
    configured_keepalive: int
    minimum_hold_time: int
    last_write: Write
    second_last_write: Write
    last_write_before_reset: Write
    second_last_write_before_reset: Write
    last_write_pulse_received: str
    last_full: str
    pulse_count: int
    last_write_pulse_before_reset: str
    socket_io: str
    socket_read: str
    socket_write: str
    last_write_thread_event_before_reset: str
    second_last_write_thread_event_before_reset: str
    last_ka_expiry_before_reset: str
    second_last_ka_expiry_before_reset: str
    last_ka_error_before_reset: str
    ka_not_sent: str
    last_ka_start_before_reset: str
    second_last_ka_start_before_reset: str
    precedence: str
    non_stop_routing: str
    graceful_restart: str
    restart_time_seconds: int
    stale_path_timeout_seconds: int
    enforcing_first_as: str
    multi_protocol_capability: str
    capabilities: Capabilities
    messages_received: int
    notifications_received: int
    receive_queue: int
    messages_sent: int
    notifications_sent: int
    send_queue: int
    minimum_advertisement_interval_seconds: int
    inbound_message_logging: str
    inbound_messages_buffered: int
    outbound_message_logging: str
    outbound_messages_buffered: int
    address_families: dict[AddressFamily, Family]
    connections_established: int
    connections_dropped: int
    local_host: str
    local_port: int
    interface_handle: str
    foreign_host: str
    foreign_port: int
    last_reset: str
    last_reset_reason: str
    peer_reset_reason: str
    time_since_last_notification_sent: str
    error_code: str
    ttl_security: str
    external_neighbor_max_hops: int


Result = dict[NeighborAddress, Neighbor]

_SESSION = (
    r"Remote router ID (?P<router_id>\S+)",
    r"BGP state = (?P<state>[^,]+)(?:, up for (?P<up_time>\S+))?",
    r"NSR State: (?P<nsr_state>.+)",
    r"BFD (?P<bfd>\S+) \((?P<bfd_state>[^)]+)\): mininterval: "
    r"(?P<n_bfd_min_interval>\S+) multiplier: (?P<n_bfd_multiplier>\S+)",
    r"BFD discriminator: (?P<n_bfd_discriminator>\S+)",
    r"Last read (?P<last_read>[^,\s]+)(?:, Last read before reset "
    r"(?P<last_read_before_reset>\S+))?",
    r"Hold time is (?P<n_hold_time_seconds>\S+), keepalive interval is "
    r"(?P<n_keepalive_interval_seconds>\S+) seconds",
    r"Configured hold time: (?P<n_configured_hold_time>\S+), keepalive: "
    r"(?P<n_configured_keepalive>\S+), min acceptable hold time: "
    r"(?P<n_minimum_hold_time>\S+)",
    r"Last write pulse rcvd\s+(?P<last_write_pulse_received>.+) last full "
    r"(?P<last_full>.+) pulse count (?P<n_pulse_count>\S+)",
    r"Last write pulse rcvd before reset (?P<last_write_pulse_before_reset>\S+)",
    r"Socket (?P<socket_io>.+) for io, (?P<socket_read>.+) for "
    r"read, (?P<socket_write>.+) for write",
    r"Last write thread event before reset "
    r"(?P<last_write_thread_event_before_reset>\S+), "
    r"second last (?P<second_last_write_thread_event_before_reset>\S+)",
    r"Last KA expiry before reset (?P<last_ka_expiry_before_reset>\S+), "
    r"second last (?P<second_last_ka_expiry_before_reset>\S+)",
    r"Last KA error before reset (?P<last_ka_error_before_reset>\S+), "
    r"KA not sent (?P<ka_not_sent>\S+)",
    r"Last KA start before reset (?P<last_ka_start_before_reset>\S+), "
    r"second last (?P<second_last_ka_start_before_reset>\S+)",
    r"Precedence: (?P<precedence>.+)",
    r"Non-stop routing is (?P<non_stop_routing>.+)",
    r"Graceful restart is (?P<graceful_restart>.+)",
    r"Restart time is (?P<n_restart_time_seconds>\S+) seconds",
    r"Stale path timeout time is (?P<n_stale_path_timeout_seconds>\S+) seconds",
    r"Enforcing first AS is (?P<enforcing_first_as>.+)",
    r"Multi-protocol capability (?P<multi_protocol_capability>.+)",
    r"Received (?P<n_messages_received>\S+) messages, "
    r"(?P<n_notifications_received>\S+) notifications, "
    r"(?P<n_receive_queue>\S+) in queue",
    r"Sent (?P<n_messages_sent>\S+) messages, (?P<n_notifications_sent>\S+) "
    r"notifications, (?P<n_send_queue>\S+) in queue",
    r"Minimum time between advertisement runs is "
    r"(?P<n_minimum_advertisement_interval_seconds>\S+) secs",
    r"Inbound message logging (?P<inbound_message_logging>.+), "
    r"(?P<n_inbound_messages_buffered>\S+) messages buffered",
    r"Outbound message logging (?P<outbound_message_logging>.+), "
    r"(?P<n_outbound_messages_buffered>\S+) messages buffered",
    r"Connections established (?P<n_connections_established>\S+); "
    r"dropped (?P<n_connections_dropped>\S+)",
    r"Local host: (?P<local_host>\S+), Local port: (?P<n_local_port>\S+), "
    r"IF Handle: (?P<interface_handle>\S+)",
    r"Foreign host: (?P<foreign_host>\S+), Foreign port: (?P<n_foreign_port>\S+)",
    r"Last reset (?P<last_reset>\S+)(?:, due to (?P<last_reset_reason>.+))?",
    r"Peer reset reason: (?P<peer_reset_reason>.+)",
    r"Time since last notification sent to neighbor: "
    r"(?P<time_since_last_notification_sent>.+)",
    r"Error Code: (?P<error_code>.+)",
    r"TTL security is (?P<ttl_security>.+)",
    r"External BGP neighbor may be up to (?P<n_external_neighbor_max_hops>\S+) "
    r"hops away\.",
)

_FAMILY = (
    r"BGP neighbor version (?P<n_neighbor_version>\S+)",
    r"Update group: (?P<update_group>\S+) Filter-group: "
    r"(?P<filter_group>\S+)(?:\s+(?P<refresh_status>.+))?",
    r"AF-dependent capabilities:",
    r"Graceful Restart capability (?P<graceful_restart_capability>.+)",
    r"Local restart time is (?P<n_local_restart_time_seconds>\S+), "
    r"RIB purge time is (?P<n_rib_purge_time_seconds>\S+) seconds",
    r"Maximum stalepath time is (?P<n_max_stalepath_time_seconds>\S+) seconds",
    r"Extended Nexthop Encoding: (?P<extended_nexthop_encoding>.+)",
    r"Route refresh request: received (?P<n_route_refresh_received>\S+), "
    r"sent (?P<n_route_refresh_sent>\S+)",
    r"Policy for incoming advertisements is (?P<inbound_policy>.+)",
    r"Policy for outgoing advertisements is (?P<outbound_policy>.+)",
    r"(?P<n_accepted_prefixes>\S+) accepted prefixes, (?P<n_bestpaths>\S+) "
    r"are bestpaths",
    r"Exact no\. of prefixes denied\s*:\s*(?P<n_exact_prefixes_denied>\S+)\.",
    r"Cumulative no\. of prefixes denied:\s*(?P<n_cumulative_prefixes_denied>\S+)\.",
    r"Prefix advertised (?P<n_prefixes_advertised>\S+), suppressed "
    r"(?P<n_prefixes_suppressed>\S+), withdrawn (?P<n_prefixes_withdrawn>\S+)",
    r"Maximum prefixes allowed (?P<n_max_prefixes_allowed>\S+)",
    r"Threshold for warning message (?P<n_warning_threshold_percent>\S+)%, "
    r"restart interval (?P<n_restart_interval_minutes>\S+) min",
    r"AIGP is (?P<aigp>.+)",
    r"Last ack version (?P<n_last_ack_version>\S+), Last synced "
    r"ack version (?P<n_last_synced_ack_version>\S+)",
    r"Outstanding version objects: current (?P<n_outstanding_version_objects>\S+), "
    r"max (?P<n_max_version_objects>\S+)(?:, refresh "
    r"(?P<n_refresh_version_objects>\S+))?",
    r"Additional-paths operation: (?P<additional_paths_operation>.+)",
    r"Advertise routes with local-label via (?P<local_label_safi>.+) SAFI",
)
_CAPABILITIES = (
    r"Route refresh: (?P<route_refresh>.+)",
    r"Graceful Restart \(GR Awareness\): (?P<graceful_restart_awareness>.+)",
    r"4-byte AS: (?P<four_byte_as>.+)",
)


def _capabilities(lines: Lines) -> Capabilities:
    capabilities = Capabilities()
    while lines.line:
        if row := lines.take(r"Address family (.+): (.+)"):
            if populated(row[2]):
                families = capabilities.setdefault("address_families", {})
                check_new(families, row[1], row[0])
                families[row[1]] = row[2]
        elif fields(capabilities, lines.line, _CAPABILITIES):
            lines.require(".+")
        else:
            break
    return capabilities


def _family(lines: Lines) -> Family:
    family = Family()
    while lines.line:
        if lines.take("An EoR was received during read-only mode"):
            check_new(
                family,
                "eor_received_during_read_only",
                "An EoR was received during read-only mode",
            )
            family["eor_received_during_read_only"] = True
        elif lines.take("Send Multicast Attributes"):
            check_new(family, "send_multicast_attributes", "Send Multicast Attributes")
            family["send_multicast_attributes"] = True
        elif fields(family, lines.line, _FAMILY):
            lines.require(".+")
        else:
            break
    return family


def _write(peer: Neighbor, line: str) -> bool:
    row = re.fullmatch(
        r"((?:Last|Second last) write(?: before reset)?) (\S+), "
        r"attempted (\S+), written (\S+)",
        line,
    )
    if not row:
        return False
    key = row[1].lower().replace(" ", "_")
    check_new(peer, key, line)
    write = Write(**integers(line, attempted=row[3], written=row[4]))
    if populated(row[2]):
        write["time"] = row[2]
    if key == "last_write":
        peer["last_write"] = write
    elif key == "second_last_write":
        peer["second_last_write"] = write
    elif key == "last_write_before_reset":
        peer["last_write_before_reset"] = write
    else:
        peer["second_last_write_before_reset"] = write
    return True


def _autonomous_systems(peer: Neighbor, row: re.Match[str]) -> None:
    for key in ("remote_as", "local_as", "link_type", "local_as_options"):
        check_new(peer, key, row[0])
    if populated(row[1]):
        peer["remote_as"] = row[1]
    if populated(row[2]):
        peer["local_as"] = row[2]
    if populated(row[3]):
        peer["local_as_options"] = row[3].split(", ")
    if populated(row[4]):
        peer["link_type"] = row[4]


def _peer(lines: Lines) -> Neighbor:
    peer = Neighbor()
    while lines.line and not lines.line.startswith("BGP neighbor is "):
        if row := lines.take(r"Remote AS (\S+), local AS (\S+), (?:(.+), )?(\S+) link"):
            _autonomous_systems(peer, row)
        elif lines.take("Neighbor capabilities:"):
            check_new(peer, "capabilities", "Neighbor capabilities:")
            peer["capabilities"] = _capabilities(lines)
        elif row := lines.take(r"For Address Family:\s+(.+)"):
            families = peer.setdefault("address_families", {})
            check_new(families, row[1], row[0])
            families[row[1]] = _family(lines)
        elif lines.take("Notification data sent:"):
            lines.require("None")
        elif fields(peer, lines.line, _SESSION) or _write(peer, lines.line):
            lines.require(".+")
        else:
            raise ValueError(lines.line)
    if not peer:
        raise ValueError(lines.line or "Missing BGP peer details")
    return peer


@register(
    OS.CISCO_IOSXR,
    r"show bgp instance (?P<instance>[^\s|]+) all all "
    r"neighbors(?: (?P<neighbor>[^\s|]+))? detail",
    doc_template="show bgp instance <instance> all all neighbors [<neighbor>] detail",
)
@register(
    OS.CISCO_IOSXR,
    r"show bgp instance (?P<instance>[^\s|]+) "
    r"(?P<vrf_type>(?!all all neighbors )[^\s|]+) (?P<vrf>[^\s|]+)"
    r"(?: (?P<address_family>[\w-]+(?: [\w-]+)?))? "
    r"neighbors(?: (?P<neighbor>[^\s|]+))? detail",
    doc_template=(
        "show bgp instance <instance> <vrf-type> <vrf> [<address-family>] "
        "neighbors [<neighbor>] detail"
    ),
)
class ShowBgpInstanceNeighborsDetailParser(
    BaseParser[Result, "ShowBgpInstanceNeighborsDetailResultWithNulls"]
):
    """Read show bgp instance <instance> all all neighbors [<neighbor>] detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result: Result = {}
        while lines.line:
            row = lines.require(r"BGP neighbor is (\S+)")
            check_new(result, row[1], row[0])
            result[row[1]] = _peer(lines)
        if not result:
            raise ValueError("Missing BGP neighbor")
        return result
