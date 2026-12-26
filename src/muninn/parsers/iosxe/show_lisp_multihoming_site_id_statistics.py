"""Parse IOS-XE show lisp multihoming site-id statistics output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

from ._lisp_multihoming import fields
from ._lisp_reports import present
from ._lisp_statistics import read_counters
from ._lisp_tables import SiteId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_multihoming_site_id_statistics import (
        ShowLispMultihomingSiteIdStatisticsResultWithNulls,
    )


class XtrControl(TypedDict, total=False):
    """Control packets at the xTR."""

    msi_map_registers_sent: int
    msi_map_notifies_received: int
    root_map_registers_sent: int
    root_map_notifies_received: int
    subscription_requests_sent: int
    publications_received: int


XTR_CONTROL = {
    "MSI Map-Registers sent": "msi_map_registers_sent",
    "MSI Map-Notifies received": "msi_map_notifies_received",
    "Root Map-Registers sent": "root_map_registers_sent",
    "Root Map-Notifies received": "root_map_notifies_received",
    "Subscription requests sent": "subscription_requests_sent",
    "Publications received": "publications_received",
}


class ServerControl(TypedDict, total=False):
    """Control packets at the map-server."""

    msi_map_registers_received: int
    msi_map_notifies_sent: int
    root_map_registers_received: int
    root_map_notifies_sent: int
    msi_locator_set_merge_updates: int
    root_locator_set_merge_updates: int
    subscription_entries_created: int
    subscription_entries_deleted: int
    publications_sent: int


SERVER_CONTROL = {
    "MSI Map-Registers received": "msi_map_registers_received",
    "MSI Map-Notifies sent": "msi_map_notifies_sent",
    "Root Map-Registers received": "root_map_registers_received",
    "Root Map-Notifies sent": "root_map_notifies_sent",
    "MSI locator-set merge updates": "msi_locator_set_merge_updates",
    "Root locator-set merge updates": "root_locator_set_merge_updates",
    "Subscription entries created/deleted": (
        "subscription_entries_created",
        "subscription_entries_deleted",
    ),
    "Publications sent": "publications_sent",
}


class XtrEid(TypedDict, total=False):
    """xTR EID registrations and publications."""

    local_mac_eids_current: int
    local_mac_eids_created: int
    local_mac_eids_deleted: int
    eid_registrations_with_msi_sent: int
    eid_registrations_with_msi_withdrawn: int
    msi_mirror_entries_current: int
    msi_mirror_entries_created: int
    msi_mirror_entries_deleted: int
    publications_applied: int
    publications_dropped: int
    proxy_to_local_replays_attempted: int


XTR_EID = {
    "Local MAC EIDs current/created/deleted": (
        "local_mac_eids_current",
        "local_mac_eids_created",
        "local_mac_eids_deleted",
    ),
    "EID registrations with MSI sent/withdrawn": (
        "eid_registrations_with_msi_sent",
        "eid_registrations_with_msi_withdrawn",
    ),
    "MSI mirror entries current/created/deleted": (
        "msi_mirror_entries_current",
        "msi_mirror_entries_created",
        "msi_mirror_entries_deleted",
    ),
    "Publications applied/dropped": ("publications_applied", "publications_dropped"),
    "Proxy-to-local replays attempted": "proxy_to_local_replays_attempted",
}


class ServerEid(TypedDict, total=False):
    """Map-server registrations and database mappings."""

    msi_tagged_eid_registrations_received: int
    msi_tagged_eid_registrations_withdrawn: int
    msi_tagged_database_mappings_current: int


SERVER_EID = {
    "MSI-tagged EID registrations received/withdrawn": (
        "msi_tagged_eid_registrations_received",
        "msi_tagged_eid_registrations_withdrawn",
    ),
    "MSI-tagged database mappings current": "msi_tagged_database_mappings_current",
}


class Events(TypedDict, total=False):
    """Site elections, transitions, and failovers."""

    df_election_count: int
    df_transitions_to_active: int
    df_transitions_to_standby: int
    peer_set_changes_applied: int
    root_id_changes_detected: int
    failovers_due_to_access: int
    failovers_due_to_peer: int
    access_ports_enabled_by_df_logic: int
    access_ports_disabled_by_df_logic: int
    msi_mirror_replay_walks_started: int
    msi_mirror_replay_walks_completed: int
    current_active_iids: int
    current_standby_iids: int


EVENTS = {
    "DF election count": "df_election_count",
    "DF transitions to active/to standby": (
        "df_transitions_to_active",
        "df_transitions_to_standby",
    ),
    "Peer-set changes applied": "peer_set_changes_applied",
    "Root-ID changes detected": "root_id_changes_detected",
    "Failovers due to access/peer": (
        "failovers_due_to_access",
        "failovers_due_to_peer",
    ),
    "Access ports enabled/disabled by DF logic": (
        "access_ports_enabled_by_df_logic",
        "access_ports_disabled_by_df_logic",
    ),
    "MSI mirror replay walks started/completed": (
        "msi_mirror_replay_walks_started",
        "msi_mirror_replay_walks_completed",
    ),
    "Current active/standby IIDs": ("current_active_iids", "current_standby_iids"),
}


class XtrErrors(TypedDict, total=False):
    """Errors at the xTR."""

    subscription_failures: int
    publications_parse_drops: int
    msi_mirror_allocation_failures: int
    df_election_failures: int
    msi_mirror_replay_failures: int


XTR_ERRORS = {
    "Subscription failures": "subscription_failures",
    "Publications parse drops": "publications_parse_drops",
    "MSI mirror allocation failures": "msi_mirror_allocation_failures",
    "DF election failures": "df_election_failures",
    "MSI mirror replay failures": "msi_mirror_replay_failures",
}


class ServerErrors(TypedDict, total=False):
    """Errors at the map-server."""

    invalid_msi_map_registers_received: int
    subscription_lookup_failures: int
    publications_build_failures: int
    msi_map_notify_send_failures: int
    root_map_notify_send_failures: int


SERVER_ERRORS = {
    "Invalid MSI Map-Registers received": "invalid_msi_map_registers_received",
    "Subscription lookup failures": "subscription_lookup_failures",
    "Publications build failures": "publications_build_failures",
    "MSI Map-Notify send failures": "msi_map_notify_send_failures",
    "Root Map-Notify send failures": "root_map_notify_send_failures",
}


class ControlPackets(TypedDict, total=False):
    """Control packet counters by role."""

    xtr: XtrControl
    map_server: ServerControl


def _control(lines: Lines) -> ControlPackets:
    result = ControlPackets()
    if lines.take("xTR:"):
        result["xtr"] = XtrControl()
        read_counters(lines, result["xtr"], XTR_CONTROL)
    if lines.take("Map-Server:"):
        result["map_server"] = ServerControl()
        read_counters(lines, result["map_server"], SERVER_CONTROL)
    if not result:
        raise ValueError(f"Missing role: {lines.next_line}")
    return result


class Eid(TypedDict, total=False):
    """EID counters by role."""

    xtr: XtrEid
    map_server: ServerEid


def _eid(lines: Lines) -> Eid:
    result = Eid()
    if lines.take("xTR:"):
        result["xtr"] = XtrEid()
        read_counters(lines, result["xtr"], XTR_EID)
    if lines.take("Map-Server:"):
        result["map_server"] = ServerEid()
        read_counters(lines, result["map_server"], SERVER_EID)
    if not result:
        raise ValueError(f"Missing role: {lines.next_line}")
    return result


class Errors(TypedDict, total=False):
    """Error counters by role."""

    xtr: XtrErrors
    map_server: ServerErrors


def _errors(lines: Lines) -> Errors:
    result = Errors()
    if lines.take("xTR:"):
        result["xtr"] = XtrErrors()
        read_counters(lines, result["xtr"], XTR_ERRORS)
    if lines.take("Map-Server:"):
        result["map_server"] = ServerErrors()
        read_counters(lines, result["map_server"], SERVER_ERRORS)
    if not result:
        raise ValueError(f"Missing role: {lines.next_line}")
    return result


class SiteStatistics(TypedDict, total=False):
    """Multihoming configuration and counters for one MSI."""

    last_cleared: str
    mode: str
    peer_sync: str
    stp_tracking: str
    current_peers: int
    current_iids: int
    control_packets: ControlPackets
    eid: Eid
    multihoming_events: Events
    errors: Errors


class ShowLispMultihomingSiteIdStatisticsResult(TypedDict):
    """Statistics by multihoming site ID."""

    sites: dict[SiteId, SiteStatistics]


@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+) statistics",
    doc_template="show lisp multihoming site-id <site-id> statistics",
)
class ShowLispMultihomingSiteIdStatisticsParser(
    BaseParser[
        ShowLispMultihomingSiteIdStatisticsResult,
        "ShowLispMultihomingSiteIdStatisticsResultWithNulls",
    ]
):
    """Parse show lisp multihoming site-id statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispMultihomingSiteIdStatisticsResult:
        """Keep site, role, and traffic direction separate."""
        lines = Lines(output, r"show lisp multihoming site-id \d+ statistics")
        row = lines.expect(
            r"LISP Multihoming Statistics for MSI (\d+) - last cleared: (.+)"
        )
        site = SiteStatistics()
        if present(row[2]):
            site["last_cleared"] = row[2]
        fields(
            lines,
            site,
            {
                "Mode": "mode",
                "Peer Sync": "peer_sync",
                "STP Tracking": "stp_tracking",
                "Current peers": "current_peers",
                "Current IIDs": "current_iids",
            },
            ("current_peers", "current_iids"),
        )
        if lines.take("Control Packets:"):
            site["control_packets"] = _control(lines)
        if lines.take("EID:"):
            site["eid"] = _eid(lines)
        if lines.take("Multihoming Events:"):
            site["multihoming_events"] = Events()
            read_counters(lines, site["multihoming_events"], EVENTS)
        if lines.take("Errors:"):
            site["errors"] = _errors(lines)
        lines.finish()
        if not site:
            raise ValueError("Missing multihoming statistics")
        return {"sites": {row[1]: site}}
