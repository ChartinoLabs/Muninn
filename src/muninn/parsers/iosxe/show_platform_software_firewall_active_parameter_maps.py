"""Parse IOS-XE firewall inspection parameter maps."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    counter_fields,
    is_placeholder,
    read_fields,
)
from muninn.parsers.iosxe._inspect import NUMBER, ParameterMapName, Protocol
from muninn.parsers.iosxe._inspect_parameters import (
    VALUE,
    SessionLimits,
    settings_block,
)
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_firewall_active_parameter_maps import (  # noqa: E501
        ShowPlatformSoftwareFirewallActiveParameterMapsResultWithNulls,
    )


class Limits(SessionLimits):
    """Resource limits within one scope of the map."""

    total_session: NotRequired[int | str]
    alert: NotRequired[str]
    simultaneous_packets_per_session: NotRequired[int]


class HalfOpen(TypedDict, total=False):
    """Half-open session thresholds."""

    high: int
    low: int
    host: int
    host_block_time: int


class TcpTimeouts(TypedDict, total=False):
    """TCP wait times in seconds."""

    syn_wait_time: int
    fin_wait_time: int


class RstControl(TypedDict, total=False):
    """TCP reset packet control states."""

    half_open: str
    half_close: str
    idle: str


class ParameterMap(TypedDict, total=False):
    """Inspection settings and resource limits for a named parameter map."""

    index: int
    parameter_map_type: str
    scope: str
    alerts: str
    audits: str
    drop_log: str
    log_flow: str
    zone_mismatch_drop: str
    multi_tenancy: str
    icmp_unreachable_allowed: str
    session_reclassify_allowed: str
    vpn_zone_security: str
    vpn_zone_allow_dia: str
    tcp_winscale_loose: str
    hsl_mode: str
    hsl_host: str
    hsl_port: int
    hsl_template_seconds: int
    hsl_template_timeout_seconds: int
    session_rate_high: int
    session_rate_low: int
    time_duration_seconds: int
    half_open: HalfOpen
    inactivity_times_seconds: dict[Protocol, int]
    inactivity_age_out_times_seconds: dict[Protocol, int]
    tcp_timeouts_seconds: TcpTimeouts
    tcp_ageout_timeouts_seconds: TcpTimeouts
    tcp_rst_pkt_control: RstControl
    udp_half_open_time_ms: int
    udp_ageout_half_open_time_ms: int
    max_sessions: int | str
    simultaneous_packets_per_session: int
    global_limits: Limits
    per_box: Limits
    vrf_pmap: Limits
    limits: Limits
    application_protocol_control: dict[Protocol, str]


class ShowPlatformSoftwareFirewallActiveParameterMapsResult(TypedDict):
    """Inspection parameter maps on the active processor."""

    parameter_maps: dict[ParameterMapName, ParameterMap]


_SETTINGS = (
    rf"Alerts: (?P<alerts>{VALUE}), Audits: (?P<audits>{VALUE}), "
    rf"Drop-Log: (?P<drop_log>{VALUE}), Log flow: (?P<log_flow>{VALUE})",
    rf"Alerts: (?P<alerts>{VALUE}), Audits: (?P<audits>{VALUE}), "
    rf"Drop-Log: (?P<drop_log>{VALUE})",
    rf"Alerts: (?P<alerts>{VALUE}), Drop-Log: (?P<drop_log>{VALUE})",
    rf"HSL Mode: (?P<hsl_mode>{VALUE}), Host: (?P<hsl_host>{VALUE}), "
    rf"Port: (?P<hsl_port>{NUMBER}), Template: (?P<hsl_template_seconds>{NUMBER}) sec",
    rf"Session Rate High: (?P<session_rate_high>{NUMBER}), "
    rf"Session Rate Low: (?P<session_rate_low>{NUMBER}), "
    rf"Time Duration: (?P<time_duration_seconds>{NUMBER}) sec",
    rf"Zone mismatch drop: (?P<zone_mismatch_drop>{VALUE})",
    rf"Multi tenancy: (?P<multi_tenancy>{VALUE})",
    rf"ICMP un?reachable allowed: (?P<icmp_unreachable_allowed>{VALUE})",
    rf"Session reclassify allowed: (?P<session_reclassify_allowed>{VALUE})",
    rf"vpn zone security: (?P<vpn_zone_security>{VALUE})",
    rf"vpn zone allow dia: (?P<vpn_zone_allow_dia>{VALUE})",
    rf"HSL Template Timeout \[sec\]: (?P<hsl_template_timeout_seconds>{NUMBER})",
)
_SESSION_SETTINGS = (
    rf"Max Sessions: (?P<max_sessions>{VALUE})",
    "Number of Simultaneous Packet per Sessions: "
    rf"(?P<simultaneous_packets_per_session>{NUMBER})",
)
_LIMITS = (
    rf"(?i:syn flood limit) ?: (?P<syn_flood_limit>{VALUE})",
    rf"(?i:total session) ?: (?P<total_session>{VALUE})",
    rf"(?i:total session) Aggressive Aging (?P<aggressive_aging>{VALUE})",
    rf"alert ?: (?P<alert>{VALUE})",
    rf"max incomplete ?: (?P<max_incomplete>{VALUE})",
    rf"max incomplete (?P<protocol>\S+): (?P<limit>{VALUE})",
    rf"max incomplete Aggressive Aging (?P<max_incomplete_aggressive_aging>{VALUE})",
    # The CLI can print the label without a packet limit.
    "Number of Simultaneous Packet per Session ?: *"
    rf"(?P<simultaneous_packets_per_session>{NUMBER}|)",
)
_HALF_OPEN = {
    "High": "high",
    "Low": "low",
    "Host": "host",
    "Host Block Time": "host_block_time",
}
_TCP = {"SYN wait time": "syn_wait_time", "FIN wait time": "fin_wait_time"}
_RST = {"half-open": "half_open", "half-close": "half_close", "idle": "idle"}


def _protocols(lines: Lines) -> dict[str, str]:
    header = lines.expect(r"Protocol\s+Status")[0]
    column = header.index("Status")
    lines.expect(SEPARATOR_DASH)
    protocols: dict[str, str] = {}
    while lines.rows and not lines.next_line.startswith("Inspect Parameter Map:"):
        line = lines.rows.popleft()
        row = re.fullmatch(rf"(\S+)\s+({VALUE})", line)
        if not row:
            row = re.fullmatch(rf"(\S{{{column}}})({VALUE})", line)
        if (
            not row
            or row.start(2) < column
            or line == header
            or re.fullmatch(SEPARATOR_DASH, line)
        ):
            raise ValueError(f"Invalid protocol status: {line}")
        add(protocols, row[1], row[2], line)
    if not protocols:
        raise ValueError("Missing application protocol statuses")
    return {k: v for k, v in protocols.items() if not is_placeholder(v)}


def _inactivity(lines: Lines) -> dict[str, int]:
    row = lines.expect(r".+")[0]
    labels = {item.partition(":")[0].strip() for item in row.split(",")}
    return counter_fields([row], {key: key for key in labels})


def _timeouts(lines: Lines, entry: ParameterMap) -> None:
    if lines.take("Half-Open:"):
        entry["half_open"] = cast(
            HalfOpen, counter_fields([lines.expect(".+")[0]], _HALF_OPEN)
        )
    if lines.take(r"Inactivity Times \[sec\]:"):
        entry["inactivity_times_seconds"] = _inactivity(lines)
    if lines.take(r"Inactivity Age-out Times \[sec\]:"):
        entry["inactivity_age_out_times_seconds"] = _inactivity(lines)
    if lines.take(r"TCP Timeouts \[sec\]:"):
        entry["tcp_timeouts_seconds"] = cast(
            TcpTimeouts, counter_fields([lines.expect(".+")[0]], _TCP)
        )
    if lines.take(r"TCP Ageout Timeouts \[sec\]:"):
        entry["tcp_ageout_timeouts_seconds"] = cast(
            TcpTimeouts, counter_fields([lines.expect(".+")[0]], _TCP)
        )
    if lines.take("TCP RST pkt control:"):
        items: dict[str, str] = {}
        for item in lines.expect(".+")[0].split(","):
            add(items, item.partition(":")[0].strip(), item, item)
        entry["tcp_rst_pkt_control"] = cast(
            RstControl, read_fields(list(items.values()), _RST, set(), strict=True)
        )
    _udp_timeouts(lines, entry)


def _udp_timeouts(lines: Lines, entry: ParameterMap) -> None:
    if lines.take(r"UDP Timeout \[msec\]:"):
        if (value := lines.number(r"UDP Half-open time: (.+)")) is not None:
            entry["udp_half_open_time_ms"] = value
    if lines.take(r"UDP Ageout Timeout \[msec\]:"):
        if (value := lines.number(r"UDP Half-open time: (.+)")) is not None:
            entry["udp_ageout_half_open_time_ms"] = value


def _limits(lines: Lines, prefix: str = "") -> Limits:
    patterns = tuple(prefix + pattern for pattern in _LIMITS)
    limits = settings_block(lines, patterns, Limits)
    if limits.get("simultaneous_packets_per_session") == "":
        del limits["simultaneous_packets_per_session"]
    return cast(Limits, limits)


def _resources(lines: Lines, entry: ParameterMap) -> None:
    lines.take("Syn Cookie and Resource Management:")
    if lines.next_line.startswith("Global "):
        entry["global_limits"] = _limits(lines, "Global ")
    if lines.take("Per Box Configuration"):
        entry["per_box"] = _limits(lines)
    if lines.next_line.startswith("VRF PMAP "):
        entry["vrf_pmap"] = _limits(lines, "VRF PMAP ")
    if bare := _limits(lines):
        entry["limits"] = bare


def _map(lines: Lines, header: re.Match[str]) -> ParameterMap:
    entry: ParameterMap = {}
    if header[2] and header[2].isdecimal():
        entry["index"] = int(header[2])
    if map_type := lines.value(r"Parameter Map Type:\s*(.*)"):
        entry["parameter_map_type"] = map_type
    if scope := lines.take(r"\S+ Parameter-Map"):
        entry["scope"] = scope[0]
    entry.update(cast(ParameterMap, settings_block(lines, _SETTINGS, ParameterMap)))
    _timeouts(lines, entry)
    sessions = settings_block(lines, _SESSION_SETTINGS, ParameterMap)
    entry.update(cast(ParameterMap, sessions))
    _resources(lines, entry)
    if loose := lines.value(r"tcp winscale loose: (.+)"):
        entry["tcp_winscale_loose"] = loose
    if lines.take("Application protocol control:"):
        if statuses := _protocols(lines):
            entry["application_protocol_control"] = statuses
    return entry


@register(OS.CISCO_IOSXE, "show platform software firewall fp active parameter-maps")
@register(OS.CISCO_IOSXE, "show platform software firewall rp active parameter-maps")
class ShowPlatformSoftwareFirewallActiveParameterMapsParser(
    BaseParser[
        ShowPlatformSoftwareFirewallActiveParameterMapsResult,
        "ShowPlatformSoftwareFirewallActiveParameterMapsResultWithNulls",
    ]
):
    """Parse firewall inspection parameter maps on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFirewallActiveParameterMapsResult:
        """Read each map with its own limits, timeouts, and protocol table."""
        # Join a wrapped protocol only when its status starts in the status column.
        output = re.sub(
            rf"(?m)^([ \t]*)(\S{{17,}})[ \t]*\r?\n\1 {{17}}({VALUE})[ \t]*\r?$",
            r"\1\2 \3",
            output,
        )
        lines = Lines.from_rows(cli_lines(output))
        lines.take("Forwarding Manager Inspect Parameter-Maps")
        maps: dict[str, ParameterMap] = {}
        while lines.rows:
            header = lines.expect(
                rf"Inspect Parameter Map: ([^\s,]+)(?:, Index ({NUMBER}))?"
            )
            add(maps, header[1], _map(lines, header), header[0])
        if not maps:
            raise ValueError("Missing inspection parameter maps")
        return {"parameter_maps": maps}
