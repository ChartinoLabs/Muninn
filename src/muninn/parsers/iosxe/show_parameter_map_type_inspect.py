"""Parse IOS-XE show parameter-map type inspect output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._inspect import NUMBER, ParameterMapName
from muninn.parsers.iosxe._inspect_parameters import (
    COMMON,
    LIMITS,
    VALUE,
    InspectionSettings,
    SessionLimits,
    settings_block,
)
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_parameter_map_type_inspect import (
        ShowParameterMapTypeInspectResultWithNulls,
    )


class GlobalVrfSettings(SessionLimits):
    """Global VRF session and packet limits."""

    total_session: NotRequired[int | str]
    packets_per_flow: NotRequired[int | str]


class ParameterMapEntry(InspectionSettings):
    """Inspection settings, timers, and thresholds for a parameter map."""

    log_flow: NotRequired[str]
    audit_trail: NotRequired[str]
    max_incomplete_low: NotRequired[int | str]
    max_incomplete_high: NotRequired[int | str]
    one_minute_low: NotRequired[int | str]
    one_minute_high: NotRequired[int | str]
    sessions_rate_low: NotRequired[int | str]
    sessions_rate_high: NotRequired[int | str]
    udp_idle_time: NotRequired[int]
    udp_ageout_time: NotRequired[int]
    udp_halfopen_idle_time_ms: NotRequired[int]
    udp_halfopen_ageout_time_ms: NotRequired[int]
    icmp_idle_time: NotRequired[int]
    icmp_ageout_time: NotRequired[int]
    dns_timeout: NotRequired[int]
    tcp_idle_time: NotRequired[int]
    tcp_ageout_time: NotRequired[int]
    tcp_finwait_time: NotRequired[int]
    tcp_fin_ageout_time: NotRequired[int]
    tcp_synwait_time: NotRequired[int]
    tcp_syn_ageout_time: NotRequired[int]
    tcp_half_open: NotRequired[str]
    tcp_half_close: NotRequired[str]
    tcp_idle: NotRequired[str]
    tcp_max_incomplete_host: NotRequired[int | str]
    tcp_block_time: NotRequired[int]
    sessions_maximum: NotRequired[int | str]
    packets_per_flow: NotRequired[int | str]
    global_vrfs: NotRequired[dict[VrfName, GlobalVrfSettings]]
    per_box: NotRequired[SessionLimits]


class ShowParameterMapTypeInspectResult(TypedDict):
    """Inspection settings by parameter map."""

    parameter_maps: dict[ParameterMapName, ParameterMapEntry]


_PACKETS = rf"number of packet per flow (?P<packets_per_flow>{VALUE})"
_SETTINGS = (
    *COMMON,
    rf"log flow (?P<log_flow>{VALUE})",
    rf"audit-trail (?P<audit_trail>{VALUE})",
    rf"max-incomplete low (?P<max_incomplete_low>{VALUE})",
    rf"max-incomplete high (?P<max_incomplete_high>{VALUE})",
    rf"one-minute low (?P<one_minute_low>{VALUE})",
    rf"one-minute high (?P<one_minute_high>{VALUE})",
    rf"sessions rate low (?P<sessions_rate_low>{VALUE})",
    rf"sessions rate high (?P<sessions_rate_high>{VALUE})",
    rf"udp idle-time (?P<udp_idle_time>{NUMBER}) "
    rf"ageout-time (?P<udp_ageout_time>{NUMBER})",
    rf"udp halfopen idle-time (?P<udp_halfopen_idle_time_ms>{NUMBER}) ms "
    rf"ageout-time (?P<udp_halfopen_ageout_time_ms>{NUMBER}) ms",
    rf"icmp idle-time (?P<icmp_idle_time>{NUMBER}) "
    rf"ageout-time (?P<icmp_ageout_time>{NUMBER})",
    rf"dns-timeout (?P<dns_timeout>{NUMBER})",
    rf"tcp idle-time (?P<tcp_idle_time>{NUMBER}) "
    rf"ageout-time (?P<tcp_ageout_time>{NUMBER})",
    rf"tcp finwait-time (?P<tcp_finwait_time>{NUMBER}) "
    rf"ageout-time (?P<tcp_fin_ageout_time>{NUMBER})",
    rf"tcp synwait-time (?P<tcp_synwait_time>{NUMBER}) "
    rf"ageout-time (?P<tcp_syn_ageout_time>{NUMBER})",
    rf"tcp half-open (?P<tcp_half_open>{VALUE}), "
    rf"half-close (?P<tcp_half_close>{VALUE}), "
    rf"idle (?P<tcp_idle>{VALUE})",
    rf"tcp max-incomplete host (?P<tcp_max_incomplete_host>{VALUE}) "
    rf"block-time (?P<tcp_block_time>{NUMBER})",
    rf"sessions maximum (?P<sessions_maximum>{VALUE})",
    _PACKETS,
)
_VRF_SETTINGS = (*LIMITS, _PACKETS, rf"total_session (?P<total_session>{VALUE})")


def _parameter_map(lines: Lines) -> ParameterMapEntry:
    entry = cast(ParameterMapEntry, settings_block(lines, _SETTINGS, ParameterMapEntry))
    while row := lines.take(r"Global VRF \((\S+)\) Configuration:"):
        vrfs = entry.setdefault("global_vrfs", {})
        if row[1] in vrfs:
            raise ValueError(f"Duplicate global VRF: {row[0]}")
        lines.expect(SEPARATOR_DASH)
        vrfs[row[1]] = cast(
            GlobalVrfSettings, settings_block(lines, _VRF_SETTINGS, GlobalVrfSettings)
        )
    if lines.take("Per Box Configuration:"):
        lines.expect(SEPARATOR_DASH)
        entry["per_box"] = cast(
            SessionLimits, settings_block(lines, LIMITS, SessionLimits)
        )
    if not entry:
        raise ValueError(f"Expected parameter map settings: {lines.next_line}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show parameter-map type inspect (?P<name>[^\s|]+)",
    doc_template="show parameter-map type inspect <name>",
)
class ShowParameterMapTypeInspectParser(
    BaseParser[
        ShowParameterMapTypeInspectResult, "ShowParameterMapTypeInspectResultWithNulls"
    ]
):
    """Parse show parameter-map type inspect."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowParameterMapTypeInspectResult:
        """Read the CLI output."""
        lines = Lines(command_body(output, r"show parameter-map type inspect \S+"))
        maps: dict[str, ParameterMapEntry] = {}
        while lines.rows:
            row = lines.expect(r"parameter-map type inspect (\S+)")
            if row[1] in maps:
                raise ValueError(f"Duplicate parameter map: {row[0]}")
            maps[row[1]] = _parameter_map(lines)
        if not maps:
            raise ValueError("Missing parameter map")
        return {"parameter_maps": maps}
