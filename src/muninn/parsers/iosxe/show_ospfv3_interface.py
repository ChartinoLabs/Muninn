"""Parse IOS-XE show ospfv3 <process-id> interface output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ospfv3 import (
    NUMBER,
    VALUE,
    blocks,
    insert,
    output_lines,
    read_fields,
    reported,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import (
    InterfaceName,
    NeighborRouterId,
    OspfProcessId,
    SchemaDoc,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ospfv3_interface import (
        ShowOspfv3InterfaceResultWithNulls,
    )


InstanceId = Annotated[str, SchemaDoc("OSPFv3 interface instance ID.")]


class FloodStatsEntry(TypedDict):
    """Interface flood queue and scan statistics."""

    index: NotRequired[str]
    queue_length: NotRequired[int]
    next: NotRequired[str]
    last_scan_length: NotRequired[int]
    max_scan_length: NotRequired[int]
    last_scan_time_ms: NotRequired[int]
    max_scan_time_ms: NotRequired[int]


class NeighborEntry(TypedDict):
    """Adjacent router role or MANET cost."""

    role: NotRequired[str]
    cost: NotRequired[int]


class CostWeights(TypedDict):
    """Weights for dynamic interface cost."""

    throughput: NotRequired[int]
    resources: NotRequired[int]
    latency: NotRequired[int]
    l2_factor: NotRequired[int]


class InterfaceEntry(TypedDict):
    """Interface state and parameters in one OSPFv3 instance."""

    status: NotRequired[str]
    line_protocol: NotRequired[str]
    line_protocol_reason: NotRequired[str]
    link_local_address: NotRequired[str]
    interface_id: NotRequired[int]
    interface_id_type: NotRequired[str]
    ip_address: NotRequired[str]
    unnumbered_interface: NotRequired[str]
    unnumbered_address: NotRequired[str]
    area: NotRequired[str]
    router_id: str
    network_type: NotRequired[str]
    cost: NotRequired[int]
    cost_type: NotRequired[str]
    cost_hysteresis: NotRequired[bool | str]
    cost_weights: NotRequired[CostWeights]
    stub_host: NotRequired[bool]
    flood_reduction: NotRequired[bool]
    transmit_delay_seconds: NotRequired[int]
    state: NotRequired[str]
    priority: NotRequired[int]
    bfd_enabled: NotRequired[bool | str]
    has_dr: NotRequired[bool]
    has_bdr: NotRequired[bool]
    dr_router_id: NotRequired[str]
    dr_address: NotRequired[str]
    bdr_router_id: NotRequired[str]
    bdr_address: NotRequired[str]
    hello_interval: NotRequired[int]
    dead_interval: NotRequired[int]
    wait_interval: NotRequired[int]
    retransmit_interval: NotRequired[int]
    hello_due_in: NotRequired[str]
    graceful_restart_helper: NotRequired[bool | str]
    flood_stats: NotRequired[FloodStatsEntry]
    neighbor_count: NotRequired[int]
    adjacent_neighbor_count: NotRequired[int]
    neighbors: NotRequired[dict[NeighborRouterId, NeighborEntry]]
    suppress_hello_count: NotRequired[int]
    incremental_hello: NotRequired[bool | str]
    local_scs_number: NotRequired[int]
    relaying: NotRequired[bool | str]


class InstanceEntry(TypedDict):
    """Interfaces participating in an OSPFv3 instance."""

    interfaces: dict[InterfaceName, InterfaceEntry]


class ProcessEntry(TypedDict):
    """Instances of a single OSPFv3 process."""

    instances: dict[InstanceId, InstanceEntry]


class ShowOspfv3InterfaceResult(TypedDict):
    """Interfaces by process and instance ID."""

    processes: dict[OspfProcessId, ProcessEntry]


_HEADER = re.compile(r"(\S+) is (.+?), line protocol is ([^(]+?)(?: \((.+)\))?")
_FIELDS = (
    re.compile(
        r"Link Local Address (?P<link_local_address>\S+), "
        rf"Interface ID (?P<interface_id>{NUMBER}) \((?P<interface_id_type>[^)]+)\)"
    ),
    re.compile(r"Internet Address (?P<ip_address>\S+)"),
    re.compile(
        r"Interface is unnumbered\. Using address of (?P<unnumbered_interface>\S+) "
        r"\((?P<unnumbered_address>\S+)\)"
    ),
    re.compile(
        r"Area (?P<area>\S+), Process ID (?P<process_id>\d+), "
        rf"Instance ID (?P<instance_id>\d+), Router ID (?P<router_id>{IPV4_ADDRESS})"
    ),
    re.compile(
        rf"Network Type (?P<network_type>{VALUE}), Cost: (?P<cost>{NUMBER})"
        rf"(?: \((?P<cost_type>{VALUE})\), "
        rf"Cost Hysteresis: (?P<cost_hysteresis>{VALUE}))?"
    ),
    re.compile(
        rf"Transmit Delay is (?P<transmit_delay_seconds>{NUMBER}) sec, "
        rf"State (?P<state>{VALUE})"
        rf"(?:, Priority (?P<priority>{NUMBER}))?(?:, BFD (?P<bfd_enabled>{VALUE}))?"
    ),
    re.compile(
        r"Designated Router \(ID\) (?P<dr_router_id>\S+), "
        r"local address (?P<dr_address>\S+)"
    ),
    re.compile(
        r"Backup Designated router \(ID\) (?P<bdr_router_id>\S+), "
        r"local address (?P<bdr_address>\S+)"
    ),
    re.compile(
        rf"Timer intervals configured, Hello (?P<hello_interval>{NUMBER}), "
        rf"Dead (?P<dead_interval>{NUMBER}), Wait (?P<wait_interval>{NUMBER}), "
        rf"Retransmit (?P<retransmit_interval>{NUMBER})"
    ),
    re.compile(rf"Hello due in (?P<hello_due_in>{VALUE})"),
    re.compile(
        rf"Graceful restart helper support (?P<graceful_restart_helper>{VALUE})"
    ),
    re.compile(
        rf"Neighbor Count is (?P<neighbor_count>{NUMBER}), "
        rf"Adjacent neighbor count is (?P<adjacent_neighbor_count>{NUMBER})"
    ),
    re.compile(rf"Suppress hello for (?P<suppress_hello_count>{NUMBER}) neighbor\(s\)"),
    re.compile(rf"Incremental Hello is (?P<incremental_hello>{VALUE})"),
    re.compile(rf"Local SCS number (?P<local_scs_number>{NUMBER})"),
    re.compile(rf"Relaying (?P<relaying>{VALUE})"),
)
_NUMBERS = frozenset(
    {
        "interface_id",
        "cost",
        "transmit_delay_seconds",
        "priority",
        "hello_interval",
        "dead_interval",
        "wait_interval",
        "retransmit_interval",
        "neighbor_count",
        "adjacent_neighbor_count",
        "suppress_hello_count",
        "local_scs_number",
    }
)
_STATES = frozenset(
    {
        "cost_hysteresis",
        "bfd_enabled",
        "graceful_restart_helper",
        "incremental_hello",
        "relaying",
    }
)
_FLAGS = {
    "Loopback interface is treated as a stub Host": ("stub_host", True),
    "Reduce LSA flooding.": ("flood_reduction", True),
    "No designated router on this network": ("has_dr", False),
    "No backup designated router on this network": ("has_bdr", False),
}
_FLOOD = (
    re.compile(rf"Index (?P<index>\S+), flood queue length (?P<queue_length>{NUMBER})"),
    re.compile(r"Next (?P<next>\S+)"),
    re.compile(
        rf"Last flood scan length is (?P<last_scan_length>{NUMBER}), "
        rf"maximum is (?P<max_scan_length>{NUMBER})"
    ),
    re.compile(
        rf"Last flood scan time is (?P<last_scan_time_ms>{NUMBER}) msec, "
        rf"maximum is (?P<max_scan_time_ms>{NUMBER}) msec"
    ),
)
_FLOOD_NUMBERS = frozenset(
    {
        "queue_length",
        "last_scan_length",
        "max_scan_length",
        "last_scan_time_ms",
        "max_scan_time_ms",
    }
)
_WEIGHTS = (
    re.compile(
        rf"Cost Weights: Throughput (?P<throughput>{NUMBER}), "
        rf"Resources (?P<resources>{NUMBER}), Latency (?P<latency>{NUMBER}), "
        rf"L2-factor (?P<l2_factor>{NUMBER})"
    ),
)
_WEIGHT_NUMBERS = frozenset(CostWeights.__annotations__)
_NEIGHBOR = re.compile(
    rf"Adjacent with neighbor ({IPV4_ADDRESS})(?:\s+\((.+)\)|, cost is ({NUMBER}))?"
)


def _parse_line(line: str, entry: dict, flood: dict) -> None:
    if read_fields(line, entry, _FIELDS, numbers=_NUMBERS, states=_STATES):
        return
    if read_fields(line, flood, _FLOOD, numbers=_FLOOD_NUMBERS):
        return
    weights = {}
    if line in _FLAGS:
        field, value = _FLAGS[line]
        insert(entry, field, value, line)
    elif read_fields(line, weights, _WEIGHTS, numbers=_WEIGHT_NUMBERS):
        if weights:
            insert(entry, "cost_weights", weights, line)
    elif match := _NEIGHBOR.fullmatch(line):
        neighbor = NeighborEntry()
        if reported(match[2]):
            neighbor["role"] = match[2]
        if reported(match[3]):
            neighbor["cost"] = int(match[3])
        insert(entry.setdefault("neighbors", {}), match[1], neighbor, line)
    else:
        raise ValueError(f"Invalid OSPFv3 interface line: {line}")


def _parse_interface(
    header: re.Match[str], lines: list[str]
) -> tuple[str, str, InterfaceEntry]:
    entry: dict = {}
    if reported(header[2]):
        entry["status"] = header[2]
    if reported(header[3]):
        entry["line_protocol"] = header[3]
    if reported(header[4]):
        entry["line_protocol_reason"] = header[4]
    flood = {}
    for line in lines:
        _parse_line(line, entry, flood)
    if entry.get("adjacent_neighbor_count") == 0:
        entry.setdefault("neighbors", {})
    if flood:
        entry["flood_stats"] = flood
    if "unnumbered_interface" in entry:
        entry["unnumbered_interface"] = canonical_interface_name(
            entry["unnumbered_interface"], os=OS.CISCO_IOSXE
        )
    if "process_id" not in entry:
        raise ValueError(f"Missing OSPFv3 process and instance for {header[0]}")
    return (
        entry.pop("process_id"),
        entry.pop("instance_id"),
        cast(InterfaceEntry, entry),
    )


@register(
    OS.CISCO_IOSXE,
    r"show ospfv3 (?P<process_id>\d+) interface",
    doc_template="show ospfv3 <process-id> interface",
)
class ShowOspfv3InterfaceParser(
    BaseParser[ShowOspfv3InterfaceResult, "ShowOspfv3InterfaceResultWithNulls"]
):
    """Parse show ospfv3 <process-id> interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfv3InterfaceResult:
        """Read the reported ospfv3 interface data."""
        processes: dict[str, ProcessEntry] = {}
        lines = output_lines(output)
        for header, body in blocks(lines, _HEADER):
            pid, instance, entry = _parse_interface(header, body)
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            process = processes.setdefault(pid, {"instances": {}})
            scope = process["instances"].setdefault(instance, {"interfaces": {}})
            insert(scope["interfaces"], name, entry, header[0])
        if not processes:
            raise ValueError("No OSPFv3 interfaces found")
        return {"processes": processes}
