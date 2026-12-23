"""Parser for 'show ip ospf traffic' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, OspfProcessId, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_traffic import ShowIpOspfTrafficResultWithNulls

TrafficNeighbor = Annotated[
    str, SchemaDoc("Neighbor from the traffic statistics heading.")
]


class GlobalCounters(TypedDict):
    """Global OSPF traffic counters."""

    last_clearing: str
    received_total: NotRequired[int]
    received_checksum_errors: NotRequired[int]
    received_hello: NotRequired[int]
    received_database_desc: NotRequired[int]
    received_link_state_req: NotRequired[int]
    received_link_state_updates: NotRequired[int]
    received_link_state_acks: NotRequired[int]
    sent_total: NotRequired[int]
    sent_hello: NotRequired[int]
    sent_database_desc: NotRequired[int]
    sent_link_state_req: NotRequired[int]
    sent_link_state_updates: NotRequired[int]
    sent_link_state_acks: NotRequired[int]


class QueueStats(TypedDict, total=False):
    """Per-queue statistics (InputQ, UpdateQ, OutputQ)."""

    limit: int
    drops: int
    max_delay: int
    max_size: int
    max_size_invalid: int
    max_size_hello: int
    max_size_db_des: int
    max_size_ls_req: int
    max_size_ls_upd: int
    max_size_ls_ack: int
    current_size: int
    current_size_invalid: int
    current_size_hello: int
    current_size_db_des: int
    current_size_ls_req: int
    current_size_ls_upd: int
    current_size_ls_ack: int


class InterfacePacketCounters(TypedDict):
    """Packet type counters (packets and bytes)."""

    packets: int
    bytes: int


class InterfaceHeaderErrors(TypedDict):
    """OSPF header error counters."""

    length: NotRequired[int]
    instance_id: NotRequired[int]
    checksum: NotRequired[int]
    auth_type: NotRequired[int]
    version: NotRequired[int]
    no_virtual_link: NotRequired[int]
    area_mismatch: NotRequired[int]
    no_sham_link: NotRequired[int]
    self: NotRequired[int]
    duplicate_id: NotRequired[int]
    hello: NotRequired[int]
    mtu_mismatch: NotRequired[int]
    nbr_ignored: NotRequired[int]
    lls: NotRequired[int]
    unknown_neighbor: NotRequired[int]
    auth_failure: NotRequired[int]
    deleted: NotRequired[int]
    length_mismatch: NotRequired[int]
    bad_source: NotRequired[int]
    self_originated: NotRequired[int]
    authentication: NotRequired[int]
    ttl_check_fail: NotRequired[int]
    adjacency_throttle: NotRequired[int]
    bfd: NotRequired[int]
    test_discard: NotRequired[int]


class InterfaceLsaErrors(TypedDict):
    """OSPF LSA error counters."""

    type: NotRequired[int]
    length: NotRequired[int]
    data: NotRequired[int]
    checksum: NotRequired[int]


class TrafficStats(TypedDict, total=False):
    """Packets by type and error counters."""

    rx_invalid: InterfacePacketCounters
    rx_hello: InterfacePacketCounters
    rx_db_des: InterfacePacketCounters
    rx_ls_req: InterfacePacketCounters
    rx_ls_upd: InterfacePacketCounters
    rx_ls_ack: InterfacePacketCounters
    rx_total: InterfacePacketCounters
    tx_failed: InterfacePacketCounters
    tx_hello: InterfacePacketCounters
    tx_db_des: InterfacePacketCounters
    tx_ls_req: InterfacePacketCounters
    tx_ls_upd: InterfacePacketCounters
    tx_ls_ack: InterfacePacketCounters
    tx_total: InterfacePacketCounters
    header_errors: InterfaceHeaderErrors
    lsa_errors: InterfaceLsaErrors


class NeighborStats(TrafficStats, total=False):
    """OSPF traffic statistics for a neighbor on an interface."""

    last_clearing: str


class InterfaceStats(TrafficStats, total=False):
    """Per-interface OSPF traffic statistics."""

    last_clearing: str
    neighbors: dict[TrafficNeighbor, NeighborStats]


class ProcessQueueStats(TypedDict):
    """Queue statistics and traffic summary for an OSPF process."""

    router_id: NotRequired[str]
    input_queue: NotRequired[QueueStats]
    update_queue: NotRequired[QueueStats]
    output_queue: NotRequired[QueueStats]
    summary_traffic: NotRequired[TrafficStats]


class ShowIpOspfTrafficResult(TypedDict):
    """Schema for 'show ip ospf traffic' parsed output."""

    global_counters: GlobalCounters
    processes: NotRequired[dict[OspfProcessId, ProcessQueueStats]]
    interfaces: NotRequired[dict[InterfaceName, InterfaceStats]]


# Module-level compiled regexes
_GLOBAL_CLEARING_RE = re.compile(r"Last clearing of OSPF traffic counters (.+)")
_GLOBAL_RCVD_TOTAL_RE = re.compile(r"Rcvd:\s+(\d+)\s+total,\s+(\d+)\s+checksum errors")
_GLOBAL_RCVD_DETAIL_RE = re.compile(
    r"(\d+)\s+hello,\s+(\d+)\s+database desc,\s+(\d+)\s+link state req"
)
_GLOBAL_RCVD_DETAIL2_RE = re.compile(
    r"(\d+)\s+link state updates,\s+(\d+)\s+link state acks"
)
_GLOBAL_SENT_TOTAL_RE = re.compile(r"Sent:\s+(\d+)\s+total")
_PROCESS_HEADER_RE = re.compile(
    rf"OSPF Router with ID \(({IPV4_ADDRESS})\) \(Process ID (\d+)\)"
)
_QUEUE_HEADER_RE = re.compile(r"OSPF queue statistics for process ID (\d+):")
_TRAFFIC_HEADING_RE = re.compile(
    r"(?m)^[ \t]*(?:Interface[ \t]+(?P<interface>[A-Z]\S+)"
    r"|Neighbor Statistics for interface (?P<parent>\S+)"
    r"|Neighbor (?P<neighbor>\S+) traffic statistics"
    r"|Summary traffic statistics for process ID (?P<process>\d+):)[ \t\r]*$"
)
_CLEARING_RE = re.compile(
    r"Last clearing of (?:interface|neighbor) traffic counters (.+)"
)
_PACKET_LINE_RE = re.compile(r"((?:RX|TX)\s+\S+(?:\s+\S+)?)\s+(\d+)\s+(\d+)")
_ERROR_RE = re.compile(r"\s*([A-Za-z][A-Za-z ]*?)\s+(\d+)\s*")
_QUEUE_LINE_RE = re.compile(
    r"^\s*([A-Za-z][A-Za-z ]*?)(?: \[msec\])?\s+(\d+)\s+(\d+)\s+(\d+)\s*$"
)


def _try_global_line(
    line: str, result: dict[str, object], in_sent: bool
) -> bool | None:
    """Try to match a global counter line.

    Returns True if matched a rcvd total, None if matched sent total,
    False if matched detail line, or raises StopIteration to signal
    end of section. Returns None-like False for no match.
    """
    m = _GLOBAL_CLEARING_RE.search(line)
    if m:
        result["last_clearing"] = m.group(1).strip()
        return in_sent

    m = _GLOBAL_RCVD_TOTAL_RE.search(line)
    if m:
        result["received_total"] = int(m.group(1))
        result["received_checksum_errors"] = int(m.group(2))
        return False

    m = _GLOBAL_SENT_TOTAL_RE.search(line)
    if m:
        result["sent_total"] = int(m.group(1))
        return True

    prefix = "sent_" if in_sent else "received_"
    m = _GLOBAL_RCVD_DETAIL_RE.search(line)
    if m:
        result[f"{prefix}hello"] = int(m.group(1))
        result[f"{prefix}database_desc"] = int(m.group(2))
        result[f"{prefix}link_state_req"] = int(m.group(3))
        return in_sent

    m = _GLOBAL_RCVD_DETAIL2_RE.search(line)
    if m:
        result[f"{prefix}link_state_updates"] = int(m.group(1))
        result[f"{prefix}link_state_acks"] = int(m.group(2))
        return in_sent

    return None


def _parse_global_counters(lines: list[str]) -> tuple[GlobalCounters, int]:
    """Parse the global OSPF statistics section.

    Returns the counters and the index of the last consumed line.
    """
    result: dict[str, object] = {}
    idx = 0
    in_sent = False

    while idx < len(lines):
        line = lines[idx]

        if _PROCESS_HEADER_RE.search(line) or _QUEUE_HEADER_RE.search(line):
            break

        matched = _try_global_line(line, result, in_sent)
        if matched is not None:
            in_sent = bool(matched)

        idx += 1

    return cast(GlobalCounters, result), idx


_SECTION_LABELS: dict[str, str] = {
    "max size": "max_size_",
    "current size": "current_size_",
}


def _apply_queue_line(
    m: re.Match[str],
    queues: dict[str, dict[str, int]],
    queue_section: str,
) -> str:
    """Apply a single queue line match to the queues dict.

    Returns the updated queue_section prefix.
    """
    label = m.group(1).strip().lower()
    values = (int(m.group(2)), int(m.group(3)), int(m.group(4)))

    key = _queue_label_to_key(label, queue_section)
    if key:
        queues.setdefault("input_queue", {})[key] = values[0]
        queues.setdefault("update_queue", {})[key] = values[1]
        queues.setdefault("output_queue", {})[key] = values[2]

    return _SECTION_LABELS.get(label, queue_section)


def _parse_queue_stats(
    lines: list[str], start: int
) -> tuple[dict[str, ProcessQueueStats], int]:
    """Parse the queue statistics of the next OSPF process."""
    processes: dict[str, ProcessQueueStats] = {}
    idx = start
    current_process_id: str | None = None
    current_router_id: str | None = None
    queues: dict[str, dict[str, int]] = {}
    queue_section: str = ""

    while idx < len(lines):
        line = lines[idx]

        m = _PROCESS_HEADER_RE.search(line)
        if m:
            if current_process_id is not None:
                break
            current_router_id = m.group(1)
            current_process_id = m.group(2)
            idx += 1
            continue

        m = _QUEUE_HEADER_RE.search(line)
        if m:
            if current_process_id is None:
                current_process_id = m.group(1)
            queues = {}
            idx += 1
            continue

        if "Interface statistics:" in line:
            idx += 1
            break

        m = _QUEUE_LINE_RE.match(line)
        if m and current_process_id is not None:
            queue_section = _apply_queue_line(m, queues, queue_section)
            idx += 1
            continue

        idx += 1

    # Store process if collected
    if current_process_id is not None and current_process_id not in processes:
        process = cast(ProcessQueueStats, queues)
        if current_router_id is not None:
            process["router_id"] = current_router_id
        processes[current_process_id] = process

    return processes, idx


def _queue_label_to_key(label: str, section: str) -> str:
    """Map a queue row label to its dict key."""
    mapping: dict[str, str] = {
        "limit": "limit",
        "drops": "drops",
        "max delay": "max_delay",
        "max size": "max_size",
        "current size": "current_size",
        "invalid": "invalid",
        "hello": "hello",
        "db des": "db_des",
        "ls req": "ls_req",
        "ls upd": "ls_upd",
        "ls ack": "ls_ack",
    }
    base = mapping.get(label, "")
    if not base:
        return ""
    if section and base not in (
        "limit",
        "drops",
        "max_delay",
        "max_size",
        "current_size",
    ):
        return f"{section}{base}"
    return base


def _try_interface_packet_line(line: str, stats: dict[str, object]) -> bool:
    """Try to parse a packet counter line, return True if matched."""
    m = _PACKET_LINE_RE.search(line)
    if not m:
        return False
    pkt_type = m.group(1).strip().lower().replace(" ", "_")
    stats[pkt_type] = InterfacePacketCounters(
        packets=int(m.group(2)), bytes=int(m.group(3))
    )
    return True


_ERROR_FIELDS = {
    "OSPF header errors": ("header_errors", InterfaceHeaderErrors),
    "OSPF LSA errors": ("lsa_errors", InterfaceLsaErrors),
}


def _read_errors(line: str, errors: dict[str, int], known: frozenset[str]) -> None:
    """Read a comma-separated line of error counters."""
    for part in line.strip().rstrip(",").split(","):
        counter = _ERROR_RE.fullmatch(part)
        name = counter[1].lower().replace(" ", "_") if counter else ""
        if not counter or name not in known or name in errors:
            msg = f"Invalid error counter: {line.strip()}"
            raise ValueError(msg)
        errors[name] = int(counter[2])


def _read_traffic(block: str) -> dict[str, Any]:
    """Read the packet table and error counters under one heading."""
    stats: dict[str, Any] = {}
    errors: tuple[dict[str, int], frozenset[str]] | None = None
    for line in block.splitlines():
        if field := _ERROR_FIELDS.get(line.strip()):
            name, schema = field
            errors = stats.setdefault(name, {}), schema.__optional_keys__
        elif not line.strip():
            errors = None
        elif errors:
            _read_errors(line, *errors)
        elif cleared := _CLEARING_RE.search(line):
            stats["last_clearing"] = cleared[1].strip()
        else:
            _try_interface_packet_line(line, stats)
    return stats


def _parse_traffic(
    output: str, processes: dict[str, ProcessQueueStats]
) -> dict[str, InterfaceStats]:
    """Read every traffic block and add the summaries to their processes."""
    interfaces: dict[str, Any] = {}
    summaries = cast(dict[str, Any], processes)
    parent = ""
    headings = list(_TRAFFIC_HEADING_RE.finditer(output))
    ends = [heading.start() for heading in headings[1:]] + [len(output)]
    for heading, end in zip(headings, ends, strict=False):
        stats = _read_traffic(output[heading.end() : end])
        if heading["parent"]:
            parent = canonical_interface_name(heading["parent"], os=OS.CISCO_IOSXE)
            continue
        if heading["process"]:
            target = summaries.setdefault(heading["process"], {})
            key = "summary_traffic"
        elif heading["neighbor"]:
            target = interfaces[parent].setdefault("neighbors", {})
            key = heading["neighbor"]
        else:
            target = interfaces
            key = canonical_interface_name(heading["interface"], os=OS.CISCO_IOSXE)
        if key in target:
            msg = f"Repeated traffic statistics: {heading[0].strip()}"
            raise ValueError(msg)
        target[key] = stats
    return interfaces


@register(OS.CISCO_IOSXE, "show ip ospf traffic")
class ShowIpOspfTrafficParser(
    BaseParser[ShowIpOspfTrafficResult, "ShowIpOspfTrafficResultWithNulls"]
):
    """Parser for 'show ip ospf traffic' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfTrafficResult:
        """Parse 'show ip ospf traffic' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed traffic statistics including global counters,
            per-process queue stats, and per-interface counters.

        Raises:
            ValueError: If required sections are missing.
        """
        lines = output.splitlines()

        global_counters, idx = _parse_global_counters(lines)
        processes: dict[str, ProcessQueueStats] = {}
        while idx < len(lines):
            found, idx = _parse_queue_stats(lines, idx)
            processes.update(found)
            if not found:
                break
        interfaces = _parse_traffic(output, processes)

        if not global_counters.get("last_clearing"):
            msg = "Missing required field: global_counters.last_clearing"
            raise ValueError(msg)

        result = ShowIpOspfTrafficResult(global_counters=global_counters)
        if processes:
            result["processes"] = processes
        if interfaces or any("Interface statistics:" in line for line in lines):
            result["interfaces"] = interfaces
        return result
