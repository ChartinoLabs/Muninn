"""IOS-XR BGP process settings, speaker statistics, and trigger histories."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._bgp_instance import INSTANCE, INSTANCE_DOC, fields, instances
from ._cli_lines import Lines, check_new, placeholder, without_prompt
from .show_bgp_instance_all_summary import InstanceName

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_instance_process_detail import (
        ResultWithNulls,
    )

SpeakerId = Annotated[str, SchemaDoc("BGP speaker process number.")]
VrfType = Annotated[str, SchemaDoc("VRF category in the speaker totals.")]
MessageType = Annotated[str, SchemaDoc("BGP message type.")]
Resource = Annotated[str, SchemaDoc("Resource named in the memory table.")]
PoolId = Annotated[str, SchemaDoc("Pool number.")]
ThreadName = Annotated[str, SchemaDoc("BGP thread name.")]


class VrfCounts(TypedDict, total=False):
    """VRFs and their neighbors."""

    total: int
    neighbors_established: int
    neighbors_configured: int


class MessageCounts(TypedDict, total=False):
    """Message totals."""

    sent: int
    received: int


class Memory(TypedDict, total=False):
    """Number of objects and memory used."""

    number: int
    memory_used: int


class Pool(TypedDict, total=False):
    """Pool counters."""

    alloc: int
    free: int


class Allocations(TypedDict, total=False):
    """Allocation counters for one address family resource."""

    allocated: int
    freed: int


class Trigger(TypedDict):
    """One trigger in the order printed."""

    timestamp: str
    version: NotRequired[int]
    table_version: NotRequired[int]
    trigger_tid: NotRequired[int]


class Thread(TypedDict):
    """Reported total and recent events, which can share timestamps."""

    total_triggers: NotRequired[int]
    triggers: list[Trigger]


class Family(TypedDict, total=False):
    """Family settings and counters in a speaker process."""

    dampening: str
    client_reflection: str
    dynamic_med: str
    dynamic_med_interval_minutes: int
    dynamic_med_timer: str
    dynamic_med_periodic_timer: str
    scan_interval: int
    total_prefixes_scanned: int
    prefixes_scanned_per_segment: int
    scan_segments: int
    nexthop_resolution_minimum_prefix_length: int
    nexthop_resolution_configuration: str
    main_table_version: int
    table_version_synced_to_rib: int
    table_version_acked_by_rib: int
    igp_notification: str
    rib_converged_version: int
    prefix_limit_reached: str
    prefix_limit_version: int
    permanent_network: str
    state: str
    bgp_table_version: int
    attribute_download: str
    label_retention_timer_minutes: int
    soft_reconfig_entries: int
    table_bit_field_size: int
    chunk_element_size: int
    trigger_history_limit: int
    threads: dict[ThreadName, Thread]
    allocations: dict[Resource, Allocations]
    memory: dict[Resource, Memory]


class Speaker(TypedDict):
    """Per-speaker data."""

    node: str
    restart_count: NotRequired[int]
    vrf_counts: NotRequired[dict[VrfType, VrfCounts]]
    messages: NotRequired[dict[MessageType, MessageCounts]]
    memory: NotRequired[dict[Resource, Memory]]
    pools: NotRequired[dict[PoolId, Pool]]
    message_logging_pools: NotRequired[dict[PoolId, Pool]]
    address_families: NotRequired[dict[AddressFamily, Family]]


class Settings(TypedDict, total=False):
    """BGP process configuration."""

    operation_mode: str
    as_number_format: str
    local_as: str
    router_id: str
    router_id_configuration: str
    cluster_id: str
    fast_external_fallover: str
    platform_rlimit_max_bytes: int
    maximum_bmp_buffer_size_mb: int
    default_bmp_buffer_size_mb: int
    neighbor_logging: str
    enforce_first_as: str
    default_local_preference: int
    default_keepalive: int
    non_stop_routing: str
    update_delay: int
    generic_scan_interval: int
    active_cluster_ids: list[str]


class Process(Settings):
    """BGP instance and speakers."""

    instance_id: int
    speakers: NotRequired[dict[SpeakerId, Speaker]]


class Result(TypedDict):
    """BGP process detail by instance name."""

    instances: dict[InstanceName, Process]


_PROCESS = (
    r"BGP is operating in (?P<operation_mode>.+) mode",
    r"Autonomous System number format: (?P<as_number_format>\S+)",
    r"Autonomous System: (?P<local_as>\S+)",
    r"Router ID: (?P<router_id>\S+)(?: \((?P<router_id_configuration>.+)\))?",
    r"Default Cluster ID: (?P<cluster_id>\S+)",
    r"Fast external fallover (?P<fast_external_fallover>.+)",
    r"Platform RLIMIT max: (?P<n_platform_rlimit_max_bytes>\S+) bytes",
    r"Maximum limit for BMP buffer size: (?P<n_maximum_bmp_buffer_size_mb>\S+) MB",
    r"Default value for BMP buffer size: (?P<n_default_bmp_buffer_size_mb>\S+) MB",
    r"Neighbor logging is (?P<neighbor_logging>.+)",
    r"Enforce first AS (?P<enforce_first_as>.+)",
    r"Default local preference: (?P<n_default_local_preference>\S+)",
    r"Default keepalive: (?P<n_default_keepalive>\S+)",
    r"Non-stop routing is (?P<non_stop_routing>.+)",
    r"Update delay: (?P<n_update_delay>\S+)",
    r"Generic scan interval: (?P<n_generic_scan_interval>\S+)",
)
_FAMILY = (
    r"Dampening is (?P<dampening>.+)",
    r"Client reflection is (?P<client_reflection>.+)",
    r"Dynamic MED is (?P<dynamic_med>.+)",
    r"Dynamic MED interval : (?P<n_dynamic_med_interval_minutes>\S+) minutes",
    r"Dynamic MED Timer : (?P<dynamic_med_timer>.+)",
    r"Dynamic MED Periodic Timer : (?P<dynamic_med_periodic_timer>.+)",
    r"Scan interval: (?P<n_scan_interval>\S+)",
    r"Total prefixes scanned: (?P<n_total_prefixes_scanned>\S+)",
    r"Prefixes scanned per segment: (?P<n_prefixes_scanned_per_segment>\S+)",
    r"Number of scan segments: (?P<n_scan_segments>\S+)",
    r"Nexthop resolution minimum prefix-length: "
    r"(?P<n_nexthop_resolution_minimum_prefix_length>\S+)"
    r"(?: \((?P<nexthop_resolution_configuration>.+)\))?",
    r"Main Table Version: (?P<n_main_table_version>\S+)",
    r"Table version synced to RIB: (?P<n_table_version_synced_to_rib>\S+)",
    r"Table version acked by RIB: (?P<n_table_version_acked_by_rib>\S+)",
    r"IGP notification: (?P<igp_notification>.+)",
    r"RIB has converged: version (?P<n_rib_converged_version>\S+)",
    r"RIB table prefix-limit reached \?\s+\[(?P<prefix_limit_reached>.+)\], "
    r"version (?P<n_prefix_limit_version>\S+)",
    r"Permanent Network (?P<permanent_network>.+)",
    r"State: (?P<state>.+?)\.?",
    r"BGP Table Version: (?P<n_bgp_table_version>\S+)",
    r"Attribute download: (?P<attribute_download>.+)",
    r"Label retention timer value (?P<n_label_retention_timer_minutes>\S+) mins",
    r"Soft Reconfig Entries: (?P<n_soft_reconfig_entries>\S+)",
    r"Table bit-field size : (?P<n_table_bit_field_size>\S+) "
    r"Chunk element size : (?P<n_chunk_element_size>\S+)",
)


def _counts(row: re.Match[str], *keys: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for key, value in zip(keys, row.groups()[1:], strict=True):
        if value is None or placeholder(value):
            continue
        if not value.isdecimal():
            raise ValueError(row[0])
        counts[key] = int(value)
    return counts


def _pairs(
    lines: Lines, heading: str, first: str, second: str, label: str = r"([^:]+)"
) -> dict[str, dict[str, int]]:
    second_column = lines.indent + lines.require(heading).start(1)
    rows: dict[str, dict[str, int]] = {}
    while not lines.line.startswith(("Address family:", "BGP instance ")):
        indent = lines.indent
        row = lines.take(label + r":\s+(\S+)(?:\s+(\S+))?")
        if not row:
            break
        check_new(rows, row[1], row[0])
        keys = (
            (second, first)
            if row[3] is None and indent + row.start(2) >= second_column
            else (first, second)
        )
        rows[row[1]] = _counts(row, *keys)
    if not rows:
        raise ValueError(lines.line or "Missing counter rows")
    return rows


def _memory(lines: Lines) -> dict[str, Memory]:
    return cast(
        dict[str, Memory],
        _pairs(lines, r"Number\s+(Mem(?:ory)? Used)", "number", "memory_used"),
    )


def _pools(lines: Lines) -> dict[str, Pool]:
    return cast(
        dict[str, Pool],
        _pairs(lines, r"Alloc\s+(Free)", "alloc", "free", r"Pool (\d+)"),
    )


def _threads(lines: Lines) -> dict[str, Thread]:
    threads: dict[str, Thread] = {}
    while first := lines.take(r"(.+? Thread)\s+(.+)"):
        check_new(threads, first[1], first[0])
        events: list[Trigger] = []
        row = first[2]
        while not row.startswith("Total triggers: "):
            event = re.fullmatch(r"(\w+\s+\d+ [\d:.]+)\s+(\S+)\s+(\S+)\s+(\S+)", row)
            if not event:
                raise ValueError(row)
            counts = _counts(event, "version", "table_version", "trigger_tid")
            events.append({"timestamp": event[1], **counts})
            row = lines.require(r".+")[0]
        thread = Thread(triggers=events)
        if not fields(thread, row, (r"Total triggers: (?P<n_total_triggers>\S+)",)):
            raise ValueError(row)
        threads[first[1]] = thread
    if not threads:
        raise ValueError(lines.line or "Missing trigger rows")
    return threads


def _family(lines: Lines) -> Family:
    family: Family = {}
    while lines.line and fields(family, lines.line, _FAMILY):
        lines.require(r".+")
    if header := lines.take(r"Last (\d+) Triggers\s+Ver\s+Tbl Ver\s+Trig TID"):
        family["trigger_history_limit"] = int(header[1])
        family["threads"] = _threads(lines)
    if lines.line.startswith("Allocated "):
        family["allocations"] = cast(
            dict[str, Allocations],
            _pairs(lines, r"Allocated\s+(Freed)", "allocated", "freed"),
        )
    if lines.line.startswith("Number "):
        family["memory"] = _memory(lines)
    return family


def _speaker(lines: Lines, node: str) -> Speaker:
    speaker = Speaker(node=node)
    if fields(speaker, lines.line, (r"Restart count: (?P<n_restart_count>\S+)",)):
        lines.require(r".+")
    if lines.take(r"Total\s+Nbrs Estab/Cfg"):
        counts: dict[str, VrfCounts] = {}
        while row := lines.take(r"(.+ VRFs):\s+(\S+)\s+([Nn]/[Aa]|[^/\s]+)/(\S+)"):
            check_new(counts, row[1], row[0])
            counts[row[1]] = cast(
                VrfCounts,
                _counts(row, "total", "neighbors_established", "neighbors_configured"),
            )
        if not counts:
            raise ValueError(lines.line or "Missing VRF counts")
        speaker["vrf_counts"] = counts
    if lines.line.startswith("Sent "):
        speaker["messages"] = cast(
            dict[str, MessageCounts],
            _pairs(lines, r"Sent\s+(Received)", "sent", "received"),
        )
    if lines.line.startswith("Number "):
        speaker["memory"] = _memory(lines)
    if lines.line.startswith("Alloc "):
        speaker["pools"] = _pools(lines)
    if lines.take("Message logging pool summary:"):
        speaker["message_logging_pools"] = _pools(lines)
    while header := lines.take(r"Address family: (.+)"):
        families = speaker.setdefault("address_families", {})
        check_new(families, header[1], header[0])
        families[header[1]] = _family(lines)
    return speaker


def _process(lines: Lines, number: int) -> Process:
    lines.require("BGP Process Information:")
    process = Process(instance_id=number)
    while lines.line:
        if clusters := lines.take(r"Active Cluster IDs:\s+(.+)"):
            check_new(process, "active_cluster_ids", clusters[0])
            if not placeholder(clusters[1]):
                process["active_cluster_ids"] = clusters[1].split()
        elif fields(process, lines.line, _PROCESS):
            lines.require(r".+")
        else:
            break
    while header := lines.take(r"BGP Speaker process: (\d+), Node: (\S+)"):
        speakers = process.setdefault("speakers", {})
        check_new(speakers, header[1], header[0])
        speakers[header[1]] = _speaker(lines, header[2])
    return process


@register(
    OS.CISCO_IOSXR,
    INSTANCE + r" process detail",
    doc_template=INSTANCE_DOC + " process detail",
)
class ShowBgpInstanceProcessDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Read detailed BGP process output for each instance."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse process settings, speaker tables, and per-family counters."""
        lines = Lines(without_prompt(output))
        return {
            "instances": {
                name: _process(lines, number) for name, number in instances(lines)
            }
        }
