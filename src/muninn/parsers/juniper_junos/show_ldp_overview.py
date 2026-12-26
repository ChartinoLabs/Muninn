"""Parser for Junos 'show ldp overview' output."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._mpls_fields import insert, junos_lines
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ldp_overview import (
        ShowLdpOverviewResultWithNulls,
    )

RoutingInstance = Annotated[str, SchemaDoc("Routing instance name.")]
SessionState = Annotated[str, SchemaDoc("LDP session state as printed.")]


class ProtocolModes(TypedDict, total=False):
    """Distribution and label handling modes."""

    distribution: str
    retention: str
    control: str


class SessionCounts(TypedDict):
    """Number of sessions in one state and their label handling modes."""

    count: NotRequired[int]
    retention: NotRequired[str]
    control: NotRequired[str]


class AutoTargetedSessions(TypedDict, total=False):
    """Auto-targeted session configuration and dynamic tunnel count."""

    auto_targeted: str
    dynamic_tunnel_session_count: int


class P2mp(TypedDict, total=False):
    """Point-to-multipoint settings."""

    recursive_route: str
    no_rsvp_tunneling: str


class Timers(TypedDict, total=False):
    """Session, discovery, and protection timers."""

    keepalive_interval: int
    keepalive_timeout: int
    link_hello_interval: int
    link_hello_hold_time: int
    targeted_hello_interval: int
    targeted_hello_hold_time: int
    label_withdraw_delay: int
    make_before_break_timeout: int
    make_before_break_switchover_delay: int
    link_protection_timeout: int


class GracefulRestart(TypedDict, total=False):
    """Graceful restart status and timers."""

    restart: str
    helper: str
    restart_in_process: str
    reconnect_time: int
    max_neighbor_reconnect_time: int
    recovery_time: int
    max_neighbor_recovery_time: int


class TrafficEngineering(TypedDict, total=False):
    """Traffic engineering options."""

    bgp_igp: str
    both_ribs: str
    mpls_forwarding: str


class Igp(TypedDict, total=False):
    """IGP synchronization and metric settings."""

    tracking_igp_metric: str
    sync_session_up_delay: int


class SessionProtection(TypedDict, total=False):
    """Protection state and timeout."""

    session_protection: str
    session_protection_timeout: int


class LdpJob(TypedDict, total=False):
    """Time and loop quanta for LDP jobs."""

    read_job_time_quantum: int
    write_job_time_quantum: int
    read_job_loop_quantum: int
    write_job_loop_quantum: int
    backup_inbound_read_job_time_quantum: int
    backup_outbound_read_job_time_quantum: int
    backup_inbound_read_job_loop_quantum: int
    backup_outbound_read_job_loop_quantum: int


class LabelAllocation(TypedDict, total=False):
    """Current and cumulative allocation counters."""

    current_number_of_ldp_labels_allocated: int
    total_number_of_ldp_labels_allocated: int
    total_number_of_ldp_labels_freed: int
    total_number_of_ldp_label_allocation_failure: int
    current_number_of_labels_allocated_by_all_protocols: int


class LdpInstance(TypedDict, total=False):
    """LDP settings and statistics for one routing instance."""

    reference_count: int
    router_id: str
    ldp_inet: str
    transport_preference: str
    message_id: int
    configuration_sequence: int
    deaggregate: str
    explicit_null: str
    ipv6_tunneling: str
    strict_targeted_hellos: str
    loopback_if_added: str
    route_preference: int
    unicast_transit_lsp_chaining: str
    p2mp_transit_lsp_chaining: str
    transit_lsp_statistics_based_on_route_statistics: str
    ldp_route_acknowledgement: str
    bgp_export: str
    ldp_mtu_discovery: str
    ldp_sr_mapping_client: str
    capabilities_enabled: str
    egress_fec_capabilities_enabled: str
    protocol_modes: ProtocolModes
    sessions: dict[SessionState, SessionCounts]
    downstream_unsolicited_sessions: dict[SessionState, SessionCounts]
    auto_targeted_sessions: AutoTargetedSessions
    p2mp: P2mp
    timers: Timers
    graceful_restart: GracefulRestart
    traffic_engineering: TrafficEngineering
    igp: Igp
    session_protection: SessionProtection
    interface_addresses_advertising: list[str]
    ldp_job: LdpJob
    label_allocation: LabelAllocation


class ShowLdpOverviewResult(TypedDict):
    """LDP overview by routing instance."""

    instances: dict[RoutingInstance, LdpInstance]


_SECTIONS = {
    "protocol_modes": ProtocolModes,
    "auto_targeted_sessions": AutoTargetedSessions,
    "p2mp": P2mp,
    "timers": Timers,
    "graceful_restart": GracefulRestart,
    "traffic_engineering": TrafficEngineering,
    "igp": Igp,
    "session_protection": SessionProtection,
    "ldp_job": LdpJob,
    "label_allocation": LabelAllocation,
}


def _key(label: str) -> str:
    # Older output spells the timeout label "Session protecton timeout".
    return "_".join(label.lower().replace("protecton", "protection").split())


def _settings(lines: list[str], schema: type) -> dict[str, object]:
    """Use the section's scalar annotations as the allowed CLI labels and types."""
    fields: dict[str, object] = {}
    for line in lines:
        for pair in re.split(r",\s+(?=[^,:]+:)", line):
            label, sep, raw = pair.partition(":")
            key = _key(label)
            value = raw.strip()
            kind = schema.__annotations__.get(key)
            if not sep or not value or kind not in (str, int):
                raise ValueError(f"Invalid LDP setting: {line}")
            if populated(value):
                if kind is int and not value.isdecimal():
                    raise ValueError(f"Invalid LDP count or timer: {line}")
                insert(fields, key, kind(value), line)
    return fields


def _sessions(lines: list[str]) -> dict[str, SessionCounts]:
    sessions: dict[str, SessionCounts] = {}
    entry: dict[str, object] | None = None
    for line in lines:
        pair = re.fullmatch(r"([^:]+):\s+(.+)", line)
        if not pair:
            raise ValueError(f"Invalid LDP session count: {line}")
        label, value = pair.groups()
        if label in ("Retention", "Control"):
            if entry is None:
                raise ValueError(f"Missing LDP session state: {line}")
            if populated(value):
                insert(entry, label.lower(), value, line)
        else:
            entry = {}
            if populated(value):
                if not value.isdecimal():
                    raise ValueError(f"Invalid LDP session count: {line}")
                entry["count"] = int(value)
            insert(sessions, label, cast(SessionCounts, entry), line)
    return sessions


def _section(key: str, heading: str, lines: list[str]) -> object:
    if key in ("sessions", "downstream_unsolicited_sessions"):
        return _sessions(lines)
    if key == "interface_addresses_advertising":
        for line in lines:
            if not re.fullmatch(IPV4_ADDRESS, line):
                raise ValueError(f"Invalid advertised address: {line}")
        return lines
    if key not in _SECTIONS:
        raise ValueError(f"Invalid LDP section: {heading}")
    return _settings(lines, _SECTIONS[key])


def _instance(lines: list[str]) -> LdpInstance:
    # Each section starts on a line with only a heading and colon.
    headings = [i for i, line in enumerate(lines) if line.endswith(":")]
    headings.append(len(lines))
    fields = _settings(lines[: headings[0]], LdpInstance)
    for start, end in pairwise(headings):
        heading = lines[start]
        key = _key(heading[:-1])
        insert(fields, key, _section(key, heading, lines[start + 1 : end]), heading)
    if not fields:
        raise ValueError("Missing LDP instance data")
    return cast(LdpInstance, fields)


@register(OS.JUNIPER_JUNOS, "show ldp overview")
class ShowLdpOverviewParser(
    BaseParser[ShowLdpOverviewResult, "ShowLdpOverviewResultWithNulls"]
):
    """Parse Junos 'show ldp overview' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowLdpOverviewResult:
        """Keep session counts and repeating mode labels under their printed state."""
        lines = junos_lines(output, cls.command)
        instances: dict[str, LdpInstance] = {}
        starts = [i for i, line in enumerate(lines) if line.startswith("Instance:")]
        if not starts or starts[0]:
            raise ValueError(f"Missing LDP instance: {lines[:1]}")
        starts.append(len(lines))
        for start, end in pairwise(starts):
            line = lines[start]
            if not (header := re.fullmatch(r"Instance:\s+(\S+)", line)):
                raise ValueError(f"Invalid LDP instance: {line}")
            insert(instances, header[1], _instance(lines[start + 1 : end]), line)
        return ShowLdpOverviewResult(instances=instances)
