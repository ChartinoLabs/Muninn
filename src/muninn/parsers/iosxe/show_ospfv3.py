"""Parse IOS-XE show ospfv3 output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import (
    NUMBER,
    PROCESS,
    VALUE,
    insert,
    parse_processes,
    read_fields,
    reported,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, AreaId, OspfProcessId, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3 import ShowOspfv3ResultWithNulls


class AreaEntry(TypedDict):
    """Interface and link-state counters for an OSPFv3 area."""

    area_type: NotRequired[str]
    num_interfaces: NotRequired[int]
    spf_executions: NotRequired[int]
    num_lsa: NotRequired[int]
    lsa_checksum_sum: NotRequired[str]
    num_dcbitless_lsa: NotRequired[int]
    num_indication_lsa: NotRequired[int]
    num_donotage_lsa: NotRequired[int]
    flood_list_length: NotRequired[int]


class SpfTimers(TypedDict):
    """Shortest path first scheduling delays."""

    initial_delay_ms: NotRequired[int]
    min_hold_ms: NotRequired[int]
    max_wait_ms: NotRequired[int]


class LsaThrottle(SpfTimers):
    """Link-state advertisement throttling and arrival timers."""

    min_arrival_ms: NotRequired[int]


class FamilyEntry(TypedDict):
    """Process settings, timers, and area counters."""

    router_id: str
    nssa_rfc: NotRequired[int]
    database_exchange_summary_list_optimization_rfc: NotRequired[int]
    mpls_vpn_superbackbone: NotRequired[bool]
    max_lsa_allowed: NotRequired[int]
    current_non_self_lsa: NotRequired[int]
    max_lsa_warning_threshold_pct: NotRequired[int]
    max_lsa_ignore_time_minutes: NotRequired[int]
    max_lsa_reset_time_minutes: NotRequired[int]
    max_lsa_ignore_count_allowed: NotRequired[int]
    max_lsa_current_ignore_count: NotRequired[int]
    event_log_enabled: NotRequired[bool | str]
    event_log_max_events: NotRequired[int]
    event_log_mode: NotRequired[str]
    is_asbr: NotRequired[bool]
    is_abr: NotRequired[bool]
    redistribution: NotRequired[list[str]]
    redistribution_max_prefixes: NotRequired[int]
    redistribution_warning_only: NotRequired[bool]
    redistribution_warning_threshold_pct: NotRequired[int]
    originating_max_metric: NotRequired[bool]
    spf_timers: NotRequired[SpfTimers]
    lsa_throttle: NotRequired[LsaThrottle]
    lsa_group_pacing_seconds: NotRequired[int]
    interface_flood_pacing_timer_ms: NotRequired[int]
    retransmission_pacing_timer_ms: NotRequired[int]
    retransmission_limit_dc: NotRequired[int]
    retransmission_limit_non_dc: NotRequired[int]
    adjacency_limit_initial: NotRequired[int]
    adjacency_limit_max: NotRequired[int]
    num_external_lsa: NotRequired[int]
    external_lsa_checksum: NotRequired[str]
    num_areas: NotRequired[int]
    num_normal_areas: NotRequired[int]
    num_stub_areas: NotRequired[int]
    num_nssa_areas: NotRequired[int]
    graceful_restart_helper: NotRequired[bool | str]
    reference_bandwidth_mbps: NotRequired[int]
    rfc1583_compatible: NotRequired[bool | str]
    areas: NotRequired[dict[AreaId, AreaEntry]]
    maintenance_mode_id: NotRequired[str]
    maintenance_mode: NotRequired[bool | str]
    maintenance_mode_timer: NotRequired[str]
    maintenance_mode_timer_value: NotRequired[int]


class VrfEntry(TypedDict):
    """Address families in a named VRF."""

    address_families: dict[AddressFamily, FamilyEntry]


class ProcessEntry(TypedDict):
    """Unscoped address families and named VRFs in one OSPFv3 process."""

    address_families: NotRequired[dict[AddressFamily, FamilyEntry]]
    vrfs: NotRequired[dict[VrfName, VrfEntry]]


class ShowOspfv3Result(TypedDict):
    """OSPFv3 data by process and address family."""

    processes: dict[OspfProcessId, ProcessEntry]


_PROCESS_FIELDS = (
    re.compile(rf"Router ID (?P<router_id>{IPV4_ADDRESS})"),
    re.compile(rf"Supports NSSA \(compatible with RFC (?P<nssa_rfc>{NUMBER})\)"),
    re.compile(
        r"Supports Database Exchange Summary List Optimization "
        rf"\(RFC (?P<database_exchange_summary_list_optimization_rfc>{NUMBER})\)"
    ),
    re.compile(
        "Maximum number of non self-generated LSA allowed "
        rf"(?P<max_lsa_allowed>{NUMBER})"
    ),
    re.compile(
        rf"Current number of non self-generated LSA (?P<current_non_self_lsa>{NUMBER})"
    ),
    re.compile(
        rf"Ignore-time (?P<max_lsa_ignore_time_minutes>{NUMBER}) minutes, "
        rf"reset-time (?P<max_lsa_reset_time_minutes>{NUMBER}) minutes"
    ),
    re.compile(
        rf"Ignore-count allowed (?P<max_lsa_ignore_count_allowed>{NUMBER}), "
        rf"current ignore-count (?P<max_lsa_current_ignore_count>{NUMBER})"
    ),
    re.compile(
        rf"Event-log (?P<event_log_enabled>{VALUE}), Maximum number of events: "
        rf"(?P<event_log_max_events>{NUMBER}), Mode: (?P<event_log_mode>{VALUE})"
    ),
    re.compile(rf"LSA group pacing timer (?P<lsa_group_pacing_seconds>{NUMBER}) secs"),
    re.compile(
        "Interface flood pacing timer "
        rf"(?P<interface_flood_pacing_timer_ms>{NUMBER}) msecs"
    ),
    re.compile(
        "Retransmission pacing timer "
        rf"(?P<retransmission_pacing_timer_ms>{NUMBER}) msecs"
    ),
    re.compile(
        rf"Retransmission limit dc (?P<retransmission_limit_dc>{NUMBER}) "
        rf"non-dc (?P<retransmission_limit_non_dc>{NUMBER})"
    ),
    re.compile(
        "EXCHANGE/LOADING adjacency limit: initial "
        rf"(?P<adjacency_limit_initial>{NUMBER}), "
        rf"process maximum (?P<adjacency_limit_max>{NUMBER})"
    ),
    re.compile(
        rf"Number of external LSA (?P<num_external_lsa>{NUMBER})\. "
        r"Checksum Sum (?P<external_lsa_checksum>\S+)"
    ),
    re.compile(
        rf"Number of areas in this router is (?P<num_areas>{NUMBER})\. "
        rf"(?P<num_normal_areas>{NUMBER}) normal (?P<num_stub_areas>{NUMBER}) stub "
        rf"(?P<num_nssa_areas>{NUMBER}) nssa"
    ),
    re.compile(
        rf"Graceful restart helper support (?P<graceful_restart_helper>{VALUE})"
    ),
    re.compile(
        rf"Reference bandwidth unit is (?P<reference_bandwidth_mbps>{NUMBER}) mbps"
    ),
    re.compile(rf"RFC1583 compatibility (?P<rfc1583_compatible>{VALUE})"),
    re.compile(rf"Maintenance Mode ID:\s+(?P<maintenance_mode_id>{NUMBER})"),
    re.compile(rf"Maintenance Mode:\s+(?P<maintenance_mode>{VALUE})"),
    re.compile(
        rf"Maintenance Mode Timer:\s+(?P<maintenance_mode_timer>{VALUE}) "
        rf"\((?P<maintenance_mode_timer_value>{NUMBER})\)"
    ),
)
_STATES = frozenset(
    {
        "event_log_enabled",
        "graceful_restart_helper",
        "rfc1583_compatible",
        "maintenance_mode",
    }
)
_NUMBERS = frozenset(
    {
        "nssa_rfc",
        "database_exchange_summary_list_optimization_rfc",
        "max_lsa_allowed",
        "current_non_self_lsa",
        "max_lsa_ignore_time_minutes",
        "max_lsa_reset_time_minutes",
        "max_lsa_ignore_count_allowed",
        "max_lsa_current_ignore_count",
        "event_log_max_events",
        "lsa_group_pacing_seconds",
        "interface_flood_pacing_timer_ms",
        "retransmission_pacing_timer_ms",
        "retransmission_limit_dc",
        "retransmission_limit_non_dc",
        "adjacency_limit_initial",
        "adjacency_limit_max",
        "num_external_lsa",
        "num_areas",
        "num_normal_areas",
        "num_stub_areas",
        "num_nssa_areas",
        "reference_bandwidth_mbps",
        "maintenance_mode_timer_value",
    }
)
_FLAGS = {
    "Connected to MPLS VPN Superbackbone": {"mpls_vpn_superbackbone": True},
    "It is an autonomous system boundary router": {"is_asbr": True},
    "It is an area border and autonomous system boundary router": {
        "is_abr": True,
        "is_asbr": True,
    },
    "Router is not originating router-LSAs with maximum metric": {
        "originating_max_metric": False
    },
}
_SPF = (
    re.compile(rf"Initial SPF schedule delay (?P<initial_delay_ms>{NUMBER}) msecs"),
    re.compile(
        "Minimum hold time between two consecutive SPFs "
        rf"(?P<min_hold_ms>{NUMBER}) msecs"
    ),
    re.compile(
        "Maximum wait time between two consecutive SPFs "
        rf"(?P<max_wait_ms>{NUMBER}) msecs"
    ),
)
_LSA = (
    re.compile(rf"Initial LSA throttle delay (?P<initial_delay_ms>{NUMBER}) msecs"),
    re.compile(rf"Minimum hold time for LSA throttle (?P<min_hold_ms>{NUMBER}) msecs"),
    re.compile(rf"Maximum wait time for LSA throttle (?P<max_wait_ms>{NUMBER}) msecs"),
    re.compile(rf"Minimum LSA arrival (?P<min_arrival_ms>{NUMBER}) msecs"),
)
_TIMERS = frozenset(
    {"initial_delay_ms", "min_hold_ms", "max_wait_ms", "min_arrival_ms"}
)
_AREA = re.compile(r"Area (\S+)\(([^)]+)\)")
_AREA_FIELDS = (
    re.compile(rf"Number of interfaces in this area is (?P<num_interfaces>{NUMBER})"),
    re.compile(rf"SPF algorithm executed (?P<spf_executions>{NUMBER}) times"),
    re.compile(
        rf"Number of LSA (?P<num_lsa>{NUMBER})\. Checksum Sum (?P<lsa_checksum_sum>\S+)"
    ),
    re.compile(rf"Number of DCbitless LSA (?P<num_dcbitless_lsa>{NUMBER})"),
    re.compile(rf"Number of indication LSA (?P<num_indication_lsa>{NUMBER})"),
    re.compile(rf"Number of DoNotAge LSA (?P<num_donotage_lsa>{NUMBER})"),
    re.compile(rf"Flood list length (?P<flood_list_length>{NUMBER})"),
)
_AREA_NUMBERS = frozenset(
    {
        "num_interfaces",
        "spf_executions",
        "num_lsa",
        "num_dcbitless_lsa",
        "num_indication_lsa",
        "num_donotage_lsa",
        "flood_list_length",
    }
)
_THRESHOLD = re.compile(rf"Threshold for warning message ({NUMBER})%")
_LIMIT = re.compile(
    rf"Maximum limit of redistributed prefixes ({NUMBER})( \(warning-only\))?"
)
_SOURCE = re.compile(r"[a-z][\w-]*(?: \d+(?:\.\d+)?)?", re.IGNORECASE)


def _read_process_field(line: str, entry: dict) -> None:
    if read_fields(line, entry, _PROCESS_FIELDS, numbers=_NUMBERS, states=_STATES):
        return
    if line in _FLAGS:
        for field, value in _FLAGS[line].items():
            insert(entry, field, value, line)
    elif match := _THRESHOLD.fullmatch(line):
        field = (
            "redistribution_warning_threshold_pct"
            if "redistribution" in entry
            else "max_lsa_warning_threshold_pct"
        )
        if reported(match[1]):
            insert(entry, field, int(match[1]), line)
    elif match := _LIMIT.fullmatch(line):
        if reported(match[1]):
            insert(entry, "redistribution_max_prefixes", int(match[1]), line)
        if match[2]:
            insert(entry, "redistribution_warning_only", True, line)
    elif line in {
        "Domain ID (none)",
        "Graceful Reload FSU Global status : None (global: None)",
    }:
        # These lines contain only placeholders.
        return
    else:
        raise ValueError(f"Invalid OSPFv3 process line: {line}")


def _read_sources(lines: list[str], start: int) -> list[str]:
    sources = []
    for line in lines[start:]:
        if not _SOURCE.fullmatch(line):
            break
        if line in sources:
            raise ValueError(f"Duplicate redistribution source: {line}")
        sources.append(line)
    return sources


def _parse_family(lines: list[str]) -> dict:
    entry: dict = {}
    area = None
    spf = {}
    throttle = {}
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if line == "Redistributing External Routes from,":
            sources = _read_sources(lines, index)
            insert(entry, "redistribution", sources, line)
            index += len(sources)
        elif match := _AREA.fullmatch(line):
            area = {"area_type": match[1]}
            insert(entry.setdefault("areas", {}), match[2], area, line)
        elif area is not None and read_fields(
            line, area, _AREA_FIELDS, numbers=_AREA_NUMBERS
        ):
            continue
        elif read_fields(line, spf, _SPF, numbers=_TIMERS):
            continue
        elif read_fields(line, throttle, _LSA, numbers=_TIMERS):
            continue
        else:
            _read_process_field(line, entry)
    _finish_family(entry, spf, throttle, lines[0])
    return entry


def _finish_family(entry: dict, spf: dict, throttle: dict, first: str) -> None:
    if spf:
        entry["spf_timers"] = spf
    if throttle:
        entry["lsa_throttle"] = throttle
    if entry.get("num_areas") == 0:
        entry.setdefault("areas", {})
    if "router_id" not in entry:
        raise ValueError(f"Missing router ID for OSPFv3 section: {first}")


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 vrf (?P<vrf>[^\s|]+)",
    doc_template="show ospfv3 vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show ospfv3")
class ShowOspfv3Parser(BaseParser[ShowOspfv3Result, "ShowOspfv3ResultWithNulls"]):
    """Parse show ospfv3."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3Result:
        """Read the reported ospfv3 data."""
        return ShowOspfv3Result(
            processes=parse_processes(output, _parse_family, PROCESS)
        )
