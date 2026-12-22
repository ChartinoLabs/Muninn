"""IOS-XR OSPF routing processes and areas."""

import re
from typing import Annotated, Required, TypedDict

from muninn.patterns import IPV4_ADDRESS
from muninn.schema import AreaId, SchemaDoc

from ._ospf import fields, insert, logical_lines, sections

ConditionName = Annotated[
    str, SchemaDoc("Condition for advertising router LSAs with the maximum metric.")
]
Tiebreaker = Annotated[str, SchemaDoc("Fast reroute tiebreaker name.")]
VrfKey = Annotated[str, SchemaDoc("VRF name or `default` when no VRF name is shown.")]
ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]


class Area(TypedDict, total=False):
    """Area counters."""

    interfaces: int
    rrr: str
    topology_version: int
    spf_executions: int
    lsa_count: int
    checksum_sum: str
    opaque_link_lsa_count: int
    opaque_link_checksum_sum: str
    dcbitless_lsa: int
    indication_lsa: int
    do_not_age_lsa: int
    flood_list_length: int
    lfa_interfaces: int
    lfa_revision: int
    per_prefix_lfa_interfaces: int
    staggered_forming: int
    staggered_full: int
    status: str
    backbone: bool


_AREA = {
    "Number of interfaces in this area is ": r"(?P<interfaces>\d+)",
    "Area has RRR ": (
        r"(?P<rrr>[^,\s]+)"
        r"(?:, topology version (?P<topology_version>\d+))?"
    ),
    "SPF algorithm executed ": r"(?P<spf_executions>\d+) times",
    "Number of LSA ": (
        r"(?P<lsa_count>\d+)"
        r"(?:\.\s+Checksum Sum (?P<checksum_sum>\S+))?"
    ),
    "Number of opaque link LSA ": (
        r"(?P<opaque_link_lsa_count>\d+)"
        r"(?:\.\s+Checksum Sum (?P<opaque_link_checksum_sum>\S+))?"
    ),
    "Number of DCbitless LSA ": r"(?P<dcbitless_lsa>\d+)",
    "Number of indication LSA ": r"(?P<indication_lsa>\d+)",
    "Number of DoNotAge LSA ": r"(?P<do_not_age_lsa>\d+)",
    "Flood list length ": r"(?P<flood_list_length>\d+)",
    "Number of LFA enabled interfaces ": (
        r"(?P<lfa_interfaces>\d+)(?:, LFA revision (?P<lfa_revision>\d+))?"
    ),
    "Number of Per Prefix LFA enabled interfaces ": (
        r"(?P<per_prefix_lfa_interfaces>\d+)"
    ),
    "Number of neighbors forming in staggered mode ": (
        r"(?P<staggered_forming>\d+)(?:, (?P<staggered_full>\d+) full)?"
    ),
}


class Condition(TypedDict, total=False):
    """Maximum metric advertisements."""

    summary_metric: int
    external_metric: int
    state: Required[str]
    duration_seconds: int
    stub_links: bool


_CONDITION = {
    "Advertise summary-LSAs with metric ": r"(?P<summary_metric>\d+)",
    "Advertise external-LSAs with metric ": r"(?P<external_metric>\d+)",
}


class Process(TypedDict, total=False):
    """Routing process settings and counters."""

    role: str
    nsr: str
    router_type: str
    maximum_redistributed_prefixes: int
    redistribution_warning_percent: int
    lsa_warning_percent: int
    maximum_non_self_generated_lsa: int
    non_self_generated_lsa: int
    ignore_time_minutes: int
    reset_time_minutes: int
    allowed_ignore_count: int
    current_ignore_count: int
    maximum_external_prefixes: int
    external_prefix_action: str
    external_warning_threshold_percent: int
    maximum_exchange_time: int
    hold_time: int
    maximum_recovery_count: int
    last_unset_reason: str
    last_set_condition: str
    last_unset_time: str
    elapsed: str
    initial_spf_delay_ms: int
    minimum_spf_hold_ms: int
    maximum_spf_wait_ms: int
    initial_lsa_delay_ms: int
    minimum_lsa_hold_ms: int
    maximum_lsa_wait_ms: int
    minimum_lsa_interval_ms: int
    minimum_lsa_arrival_ms: int
    lsa_refresh_interval_seconds: int
    lsa_group_pacing_seconds: int
    flood_pacing_ms: int
    retransmission_pacing_ms: int
    adjacency_stagger: str
    initial_per_area: int
    stagger_maximum: int
    neighbors_forming: int
    neighbors_full: int
    maximum_interfaces: int
    maximum_paths: int
    external_lsa_count: int
    external_checksum_sum: str
    opaque_as_lsa_count: int
    opaque_as_checksum_sum: str
    dcbitless_external_and_opaque_as_lsa: int
    do_not_age_external_and_opaque_as_lsa: int
    area_count: int
    normal_areas: int
    stub_areas: int
    nssa_areas: int
    external_flood_list_length: int
    nsf: str
    microloop_state: str
    microloop_avoidance: str
    microloop_type: str
    microloop_delay: int
    auto_cost: str
    reference_bandwidth: int
    snmp_trap: str
    ldp_sync: str
    sync_status: str
    lsd_status: str
    lsd_revision: int
    global_block: str
    global_block_status: str
    local_block: str
    local_block_status: str
    advertise_local: str
    receive_remote: str
    strict_spf: str
    router_id: Required[str]
    areas: dict[AreaId, Area]
    conditions: dict[ConditionName, Condition]
    maximum_metric: bool
    single_tos_only: bool
    opaque_lsa: bool
    redistributed: list[str]
    traps: list[str]
    tiebreakers: dict[Tiebreaker, int]


_PROCESS = {
    "Role:": r"(?P<role>.+)",
    "NSR (Non-stop routing) is ": r"(?P<nsr>\S+)",
    "It is an ": r"(?P<router_type>.+) router",
    "Maximum number of redistributed prefixes ": (
        r"(?P<maximum_redistributed_prefixes>\d+)"
    ),
    "Maximum number of non self-generated LSA allowed ": (
        r"(?P<maximum_non_self_generated_lsa>\d+)"
    ),
    "Current number of non self-generated LSA ": r"(?P<non_self_generated_lsa>\d+)",
    "Ignore-time ": (
        r"(?P<ignore_time_minutes>\d+) minutes"
        r"(?:, reset-time (?P<reset_time_minutes>\d+) minutes)?"
    ),
    "Ignore-count allowed ": (
        r"(?P<allowed_ignore_count>\d+)"
        r"(?:, current ignore-count (?P<current_ignore_count>\d+))?"
    ),
    "Maximum number of external prefixes per router ": (
        r"(?P<maximum_external_prefixes>\d+)(?: \((?P<external_prefix_action>.+)\))?"
    ),
    "Warning threshold ": r"(?P<external_warning_threshold_percent>\d+)%",
    "Maximum Exchange time ": (
        r"(?P<maximum_exchange_time>\d+)"
        r"(?: Hold time (?P<hold_time>\d+)"
        r"(?: Max Recovery count (?P<maximum_recovery_count>\d+))?)?"
    ),
    "Last max-metric unset reason:": r"(?P<last_unset_reason>.+)",
    "Last max-metric set condition:": r"(?P<last_set_condition>.+)",
    "Last max-metric unset time:": (
        r"(?P<last_unset_time>[^,]+)(?:, Time elapsed: (?P<elapsed>\S+))?"
    ),
    "Initial SPF schedule delay ": r"(?P<initial_spf_delay_ms>\d+) msecs",
    "Minimum hold time between two consecutive SPFs ": (
        r"(?P<minimum_spf_hold_ms>\d+) msecs"
    ),
    "Maximum wait time between two consecutive SPFs ": (
        r"(?P<maximum_spf_wait_ms>\d+) msecs"
    ),
    "Initial LSA throttle delay ": r"(?P<initial_lsa_delay_ms>\d+) msecs",
    "Minimum hold time for LSA throttle ": r"(?P<minimum_lsa_hold_ms>\d+) msecs",
    "Maximum wait time for LSA throttle ": r"(?P<maximum_lsa_wait_ms>\d+) msecs",
    "Minimum LSA interval ": (
        r"(?P<minimum_lsa_interval_ms>\d+) msecs"
        r"(?:\. Minimum LSA arrival (?P<minimum_lsa_arrival_ms>\d+) msecs)?"
    ),
    "Minimum LSA arrival ": r"(?P<minimum_lsa_arrival_ms>\d+) msecs",
    "LSA refresh interval ": r"(?P<lsa_refresh_interval_seconds>\d+) seconds",
    "LSA group pacing timer ": r"(?P<lsa_group_pacing_seconds>\d+) secs",
    "Interface flood pacing timer ": r"(?P<flood_pacing_ms>\d+) msecs",
    "Retransmission pacing timer ": r"(?P<retransmission_pacing_ms>\d+) msecs",
    "Flood pacing interval ": (
        r"(?P<flood_pacing_ms>\d+) msecs"
        r"(?:\. Retransmission pacing interval "
        r"(?P<retransmission_pacing_ms>\d+) msecs)?"
    ),
    "Adjacency stagger ": (
        r"(?P<adjacency_stagger>[^;\s]+)"
        r"(?:; initial \(per area\): (?P<initial_per_area>\d+)"
        r"(?:, maximum: (?P<stagger_maximum>\d+))?)?"
    ),
    "Number of neighbors forming:": (
        r"(?P<neighbors_forming>\d+)(?:, (?P<neighbors_full>\d+) full)?"
    ),
    "Maximum number of configured interfaces ": r"(?P<maximum_interfaces>\d+)",
    "Maximum number of configured paths ": r"(?P<maximum_paths>\d+)",
    "Number of external LSA ": (
        r"(?P<external_lsa_count>\d+)"
        r"(?:\. Checksum Sum (?P<external_checksum_sum>\S+))?"
    ),
    "Number of opaque AS LSA ": (
        r"(?P<opaque_as_lsa_count>\d+)"
        r"(?:\. Checksum Sum (?P<opaque_as_checksum_sum>\S+))?"
    ),
    "Number of DCbitless external and opaque AS LSA ": (
        r"(?P<dcbitless_external_and_opaque_as_lsa>\d+)"
    ),
    "Number of DoNotAge external and opaque AS LSA ": (
        r"(?P<do_not_age_external_and_opaque_as_lsa>\d+)"
    ),
    "Number of areas in this router is ": (
        r"(?P<area_count>\d+)"
        r"(?:\. (?P<normal_areas>\d+) normal"
        r"(?: (?P<stub_areas>\d+) stub"
        r"(?: (?P<nssa_areas>\d+) nssa)?)?)?"
    ),
    "External flood list length ": r"(?P<external_flood_list_length>\d+)",
    "Non-Stop Forwarding ": r"(?P<nsf>[^\s,;.]+)",
    "Microloop avoidance is ": r"(?P<microloop_state>.+)",
    "Microloop avoidance ": (
        r"(?P<microloop_avoidance>[^,]+)"
        r"(?:, Type: (?P<microloop_type>[^,]+)"
        r"(?:, Delay Time: (?P<microloop_delay>\d+))?)?"
    ),
    "Auto cost is ": (
        r"(?P<auto_cost>[^\s,;.]+)"
        r"(?:\. Reference bandwidth (?P<reference_bandwidth>\d+))?"
    ),
    "SNMP trap is ": r"(?P<snmp_trap>\S+)",
    "LDP Sync ": r"(?P<ldp_sync>[^,\s]+)(?:, Sync Status: (?P<sync_status>.+))?",
    "LSD ": r"(?P<lsd_status>.+?)(?:, revision (?P<lsd_revision>\d+)|$)",
    "Segment Routing Global Block ": (
        r"(?P<global_block>[^,]+)(?:, (?P<global_block_status>.+))?"
    ),
    "Segment Routing Local Block": (
        r"(?:\((?P<local_block>\S+)\))?, (?P<local_block_status>.+)"
    ),
    "Segment Routing prefix-sid-map,": (
        r"Advertise local: (?P<advertise_local>[^,\s]+)"
        r"(?:, Receive remote: (?P<receive_remote>\S+))?"
    ),
    "Strict-SPF capability is ": r"(?P<strict_spf>\S+)",
}


class Processes(TypedDict):
    """Routing processes by VRF."""

    vrfs: dict[VrfKey, dict[ProcessId, Process]]


def _warnings(entry: Process, lines: list[str]) -> None:
    # XR uses the same threshold label for two different limits.
    lsa_limit = False
    for line in lines:
        if line.startswith("Maximum number of non self-generated LSA"):
            lsa_limit = True
        elif line.startswith("Maximum number of redistributed prefixes"):
            lsa_limit = False
        elif line.startswith("Threshold for warning message "):
            match = re.match(r"Threshold for warning message (\d+)%(?=$|[\s,;])", line)
            if not match:
                continue
            value = int(match[1])
            if lsa_limit:
                if "lsa_warning_percent" in entry:
                    raise ValueError("Duplicate warning threshold")
                entry["lsa_warning_percent"] = value
            else:
                if "redistribution_warning_percent" in entry:
                    raise ValueError("Duplicate warning threshold")
                entry["redistribution_warning_percent"] = value


def _options(entry: Process, lines: list[str]) -> None:
    redistributing = False
    for line in lines:
        if line == "Supports only single TOS(TOS0) routes":
            entry["single_tos_only"] = True
        elif line == "Supports opaque LSA":
            entry["opaque_lsa"] = True
        elif line == "Router is not originating router-LSAs with maximum metric":
            entry["maximum_metric"] = False
        elif line == "Originating router-LSAs with maximum metric":
            entry["maximum_metric"] = True
        elif re.fullmatch(r"ospfv3\w+", line):
            entry.setdefault("traps", []).append(line)
        elif line == "Redistributing External Routes from,":
            redistributing = True
        elif line.startswith("Maximum number of redistributed prefixes "):
            redistributing = False
        elif redistributing and re.fullmatch(r"[a-z][\w-]*(?: [\w.-]+)?", line):
            entry.setdefault("redistributed", []).append(line)


def _tiebreakers(entry: Process, lines: list[str]) -> None:
    for line in lines:
        if line.startswith("SNMP trap"):
            break
        if re.fullmatch(r"Name\s+Index", line):
            continue
        if re.fullmatch(r"[\w /()-]+", line) and "  " in line:
            name, index = re.split(r"\s{2,}", line, maxsplit=1)
            if index.isdecimal():
                insert(entry.setdefault("tiebreakers", {}), name, int(index))


def _process(router: str, body: list[str]) -> Process:
    start = next(
        (i for i, line in enumerate(body) if re.match(r"Area (?:BACKBONE|\d)", line)),
        len(body),
    )
    lines = body[:start]
    entry = fields(Process, lines, _PROCESS)
    _options(entry, lines)
    _warnings(entry, lines)
    if "IPFRR per-prefix tiebreakers:" in lines:
        _tiebreakers(entry, lines[lines.index("IPFRR per-prefix tiebreakers:") + 1 :])
    for cond, rows in sections(
        lines,
        "Condition:",
        r"Condition: ([^,]+?)(?: for (\d+) seconds)?,? State: (\S+)",
    ):
        item = fields(Condition, rows, _CONDITION)
        item["state"] = cond[3]
        if cond[2]:
            item["duration_seconds"] = int(cond[2])
        if "Advertise stub links with maximum metric in router-LSAs" in rows:
            item["stub_links"] = True
        insert(entry.setdefault("conditions", {}), cond[1], item)
    for header, rows in sections(
        body, r"Area (?:BACKBONE|\d)", r"Area (?:BACKBONE\((\S+)\)|(\S+))(?: \((.+)\))?"
    ):
        area = fields(Area, rows, _AREA)
        if not area:
            raise ValueError("Missing OSPF area fields")
        if header[1]:
            area["backbone"] = True
        if header[3]:
            area["status"] = header[3]
        insert(entry.setdefault("areas", {}), header[1] or header[2], area)
    if len(entry) == 0:
        raise ValueError("Empty OSPF process")
    entry["router_id"] = router
    return entry


def parse_processes(output: str) -> Processes:
    """Group routing processes by VRF and process ID."""
    result = Processes(vrfs={})
    lines = logical_lines(output)
    for header, body in sections(
        lines,
        r"(?:VRF .* in )?Routing Process ",
        r'(?:VRF (\S+) in )?Routing Process "ospf(?:v3)? (\S+)" with ID'
        rf" ({IPV4_ADDRESS})",
    ):
        insert(
            result["vrfs"].setdefault(header[1] or "default", {}),
            header[2],
            _process(header[3], body),
        )
    if not result["vrfs"]:
        raise ValueError("No OSPF process")
    return result
