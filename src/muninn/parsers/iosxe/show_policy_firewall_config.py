"""Parse IOS-XE show policy-firewall config output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._inspect import (
    NUMBER,
    ClassMapName,
    ParameterMapName,
    ZonePairName,
    is_missing,
    join_class_headers,
    matches,
)
from muninn.parsers.iosxe._inspect_parameters import VALUE, settings_block
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_firewall_config import (
        ShowPolicyFirewallConfigResultWithNulls,
    )


class Zone(TypedDict):
    """Security zone and member interfaces."""

    name: str
    member_interfaces: NotRequired[list[str]]


class ClassEntry(TypedDict):
    """Inspection class, action, and parameter map assignment."""

    match_type: str
    matches: NotRequired[list[str]]
    action: NotRequired[str]
    parameter_map: NotRequired[str]


class ZonePairEntry(TypedDict):
    """Policy applied between the source and destination zones."""

    source_zone: Zone
    destination_zone: Zone
    service_policy: NotRequired[str]
    classes: NotRequired[dict[ClassMapName, ClassEntry]]


class ParameterMapEntry(TypedDict):
    """Inspection parameter map configuration."""

    alert_messages: NotRequired[str]
    all_application_inspection: NotRequired[str]
    audit_trailing: NotRequired[str]
    logging_dropped_packets: NotRequired[str]
    logging_flow: NotRequired[str]
    utd_context_id: NotRequired[int]
    icmp_idle_time_seconds: NotRequired[int]
    icmp_ageout_time_seconds: NotRequired[int]
    dns_idle_time_seconds: NotRequired[int]
    tcp_half_open: NotRequired[str]
    tcp_half_close: NotRequired[str]
    tcp_idle: NotRequired[str]
    tcp_idle_time_seconds: NotRequired[int]
    tcp_ageout_time_seconds: NotRequired[int]
    tcp_fin_wait_time_seconds: NotRequired[int]
    tcp_fin_ageout_time_seconds: NotRequired[int]
    tcp_syn_wait_time_seconds: NotRequired[int]
    tcp_syn_ageout_time_seconds: NotRequired[int]
    tcp_loose_window_scaling_enforcement: NotRequired[str]
    tcp_max_half_open_connections_per_host: NotRequired[int | str]
    tcp_block_time_minutes: NotRequired[int]
    udp_half_open_idle_time_ms: NotRequired[int]
    udp_half_open_ageout_time_ms: NotRequired[int]
    udp_idle_time_seconds: NotRequired[int]
    udp_ageout_time_seconds: NotRequired[int]
    connections_per_minute_threshold_low: NotRequired[int | str]
    connections_per_minute_threshold_high: NotRequired[int | str]
    connection_rate_threshold_low: NotRequired[int | str]
    connection_rate_threshold_high: NotRequired[int | str]
    max_incomplete_threshold_low: NotRequired[int | str]
    max_incomplete_threshold_high: NotRequired[int | str]
    maximum_inspect_sessions: NotRequired[int | str]
    total_packets_per_flow: NotRequired[int | str]
    zone_mismatch_drop: NotRequired[str]


class ShowPolicyFirewallConfigResult(TypedDict):
    """Zone policies and parameter map definitions."""

    zone_pairs: dict[ZonePairName, ZonePairEntry]
    parameter_maps: NotRequired[dict[ParameterMapName, ParameterMapEntry]]


_SETTINGS = (
    rf"alert messages *: (?P<alert_messages>{VALUE})",
    rf"all application inspection *: (?P<all_application_inspection>{VALUE})",
    rf"audit trailing *: (?P<audit_trailing>{VALUE})",
    rf"logging dropped-packets *: (?P<logging_dropped_packets>{VALUE})",
    rf"logging flow *: (?P<logging_flow>{VALUE})",
    rf"UTD Context ID *: (?P<utd_context_id>{NUMBER})",
    rf"dns session idle-time *: (?P<dns_idle_time_seconds>{NUMBER}) sec",
    rf"tcp session half-open *: (?P<tcp_half_open>{VALUE}), "
    rf"half-close: (?P<tcp_half_close>{VALUE}), idle: (?P<tcp_idle>{VALUE})",
    r"tcp loose window scaling enforcement *: "
    rf"(?P<tcp_loose_window_scaling_enforcement>{VALUE})",
    r"tcp max-half-open connections/host *: "
    rf"(?P<tcp_max_half_open_connections_per_host>{VALUE}) "
    rf"block-time: (?P<tcp_block_time_minutes>{NUMBER}) min",
    rf"udp half-open session idle-time *: (?P<udp_half_open_idle_time_ms>{NUMBER}) ms, "
    rf"ageout-time: (?P<udp_half_open_ageout_time_ms>{NUMBER}) ms",
    r"sessions, maximum no\. of inspect sessions *: "
    rf"(?P<maximum_inspect_sessions>{VALUE})",
    rf"total number of packets per flow *: (?P<total_packets_per_flow>{VALUE})",
    rf"zone mismatch drop option *: (?P<zone_mismatch_drop>{VALUE})",
    *(
        rf"{protocol} session idle-time *: "
        rf"(?P<{protocol}_idle_time_seconds>{NUMBER}) sec, "
        rf"ageout-time: (?P<{protocol}_ageout_time_seconds>{NUMBER}) sec"
        for protocol in ("icmp", "tcp", "udp")
    ),
    *(
        rf"tcp session {flag} wait-time *: "
        rf"(?P<tcp_{flag.lower()}_wait_time_seconds>{NUMBER}) sec, "
        rf"{flag} ageout-time: (?P<tcp_{flag.lower()}_ageout_time_seconds>{NUMBER}) sec"
        for flag in ("FIN", "SYN")
    ),
    *(
        rf"sessions, {label} threshold \({level}\) *: "
        rf"(?P<{key}_threshold_{level}>{VALUE})"
        for label, key in (
            ("connections/min", "connections_per_minute"),
            ("connection rate", "connection_rate"),
            ("max-incomplete", "max_incomplete"),
        )
        for level in ("low", "high")
    ),
)


def _zone(lines: Lines, label: str) -> Zone:
    row = lines.expect(label + r" Zone\s*:\s*(\S+)")
    zone = Zone(name=row[1])
    if lines.take("Member Interfaces:"):
        members = []
        if is_missing(lines.next_line):
            lines.rows.popleft()
        while interface := lines.take(INTERFACE_NAME):
            members.append(canonical_interface_name(interface[0], os=OS.CISCO_IOSXE))
        zone["member_interfaces"] = members
    return zone


def _pair(lines: Lines) -> ZonePairEntry:
    entry = ZonePairEntry(
        source_zone=_zone(lines, "Source"), destination_zone=_zone(lines, "Destination")
    )
    if policy := lines.value(r"Service-policy inspect\s*:\s*(.+)"):
        entry["service_policy"] = policy
    while row := lines.take(r"Class-map\s*:\s*(\S+) \((\S+)\)"):
        classes = entry.setdefault("classes", {})
        if row[1] in classes:
            raise ValueError(f"Duplicate class map: {row[0]}")
        item = ClassEntry(match_type=row[2])
        if criteria := matches(lines):
            item["matches"] = criteria
        if action := lines.value(r"Action\s*:\s*(.+)"):
            item["action"] = action
        if name := lines.value(r"Parameter-map\s*:\s*(.+)"):
            item["parameter_map"] = name
        classes[row[1]] = item
    return entry


def _maps(lines: Lines) -> dict[str, ParameterMapEntry]:
    lines.expect("Parameter-map Configuration:")
    maps: dict[str, ParameterMapEntry] = {}
    while lines.rows:
        row = lines.expect(r"Parameter-map type inspect:\s*(\S+)")
        if row[1] in maps:
            raise ValueError(f"Duplicate parameter map: {row[0]}")
        lines.expect(SEPARATOR_DASH)
        settings = settings_block(lines, _SETTINGS, ParameterMapEntry)
        if not settings:
            raise ValueError(f"Missing parameter map settings: {lines.next_line}")
        maps[row[1]] = cast(ParameterMapEntry, settings)
    if not maps:
        raise ValueError("Missing parameter maps")
    return maps


@register(
    OS.CISCO_IOSXE,
    r"show policy-firewall config zone-pair (?P<zone_pair>[^\s|]+)",
    doc_template="show policy-firewall config zone-pair <zone-pair>",
)
@register(OS.CISCO_IOSXE, "show policy-firewall config")
class ShowPolicyFirewallConfigParser(
    BaseParser[
        ShowPolicyFirewallConfigResult, "ShowPolicyFirewallConfigResultWithNulls"
    ]
):
    """Parse show policy-firewall config."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyFirewallConfigResult:
        """Read the CLI output."""
        lines = Lines(
            join_class_headers(
                command_body(output, r"show policy-firewall config(?: zone-pair \S+)?")
            )
        )
        pairs: dict[str, ZonePairEntry] = {}
        while row := lines.take(r"Zone-pair\s*:\s*(\S+)"):
            if row[1] in pairs:
                raise ValueError(f"Duplicate zone pair: {row[0]}")
            pairs[row[1]] = _pair(lines)
        if not pairs:
            raise ValueError(f"Expected zone pair: {lines.next_line}")
        result = ShowPolicyFirewallConfigResult(zone_pairs=pairs)
        if lines.take(SEPARATOR_DASH):
            result["parameter_maps"] = _maps(lines)
        lines.finish()
        return result
