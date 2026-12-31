"""Parse Ruckus FastIron 'show interfaces' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    fields,
    flag,
    insert,
    lines,
    match_row,
    port,
    take,
)
from muninn.patterns import IPV4_PREFIX, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_interfaces import (
        ShowInterfacesResultWithNulls,
    )


QueueId = Annotated[str, SchemaDoc("Egress queue number.")]


class Queue(TypedDict, total=False):
    """Egress queue packet counts."""

    queued_packets: int
    dropped_packets: int


class Drops(TypedDict, total=False):
    """Oversubscribed ingress drop counters."""

    high_priority_drop: int
    low_priority_drop: int
    total_drop: int


class Rate(TypedDict, total=False):
    """Traffic during the printed interval."""

    interval_seconds: int
    bits_per_second: int
    packets_per_second: int
    utilization_percent: float


class Counters(TypedDict, total=False):
    """Input and output totals."""

    packets_input: int
    bytes_input: int
    no_buffer: int
    received_broadcasts: int
    received_multicasts: int
    received_unicasts: int
    input_errors: int
    crc: int
    frame: int
    ignored: int
    runts: int
    giants: int
    packets_output: int
    bytes_output: int
    underruns: int
    transmitted_broadcasts: int
    transmitted_multicasts: int
    transmitted_unicasts: int
    output_errors: int
    collisions: int


class Trunk(TypedDict):
    """Trunk members and primary port or LAG interface."""

    ports: list[str]
    primary_port: NotRequired[str]
    lag_interface: NotRequired[str]


class Interface(TypedDict, total=False):
    """Link state, configuration, and traffic reported for an interface."""

    status: str
    line_protocol: str
    port_status: str
    port_status_duration: str
    hardware: str
    address: str
    bia: str
    interface_type: str
    configured_speed: str
    actual_speed: str
    configured_duplex: str
    actual_duplex: str
    configured_mdi_mode: str
    actual_mdi_mode: str
    l2_vlan_id: int
    l2_vlan_count: int
    vlan_member: bool
    port_mode: str
    dual_mode_vlan: int
    port_state: str
    stacking_port: bool
    bpdu_guard: str
    root_protect: str
    designated_protect: str
    link_error_dampening: str
    stp: str
    priority: str
    mac_learning: str
    openflow: str
    openflow_hybrid_mode: str
    flow_control: str
    flow_control_config: str
    flow_control_oper: str
    flow_control_negotiation: str
    mirror: str
    monitor: str
    monitor_direction: str
    mac_notification: str
    active_trunk: Trunk
    configured_trunk: Trunk
    port_name: str
    ipg_mii_bits_time: int
    ipg_gmii_bits_time: int
    ipg_bit_times: int
    internet_address: str
    ip_mtu_bytes: int
    mtu_bytes: int
    encapsulation: str
    mmu_mode: str
    input_rate: Rate
    output_rate: Rate
    counters: Counters
    relay_agent_information_option: str
    protected: bool
    mac_port_security: str
    egress_queues: dict[QueueId, Queue]
    uc_egress_queues: dict[QueueId, Queue]
    mc_egress_queues: dict[QueueId, Queue]
    oversubscribed_ingress_drops: Drops


class ShowInterfacesResult(TypedDict):
    """FastIron interface details by port."""

    interfaces: dict[InterfaceName, Interface]


_HEADER = r"(.+?) is (.+?), line protocol is (.+)"
_FLOW = r"Flow Control is (?:config (\S+), oper (\S+)(?:, negotiation (\S+))?|(\S+))"
_FLOW_KEYS = (
    "flow_control_config flow_control_oper flow_control_negotiation flow_control"
)
_OPENFLOW = r"Openflow is (\S+),\s+Openflow Hybrid mode is (\S+)"
_ATTRIBUTES = (
    (r"Port (\S+) for (.+)", "port_status port_status_duration"),
    (
        rf"Hardware is\s+(\S+)\s*, address is ({MAC_ADDRESS}) \(bia ({MAC_ADDRESS})\)",
        "hardware address bia",
    ),
    (r"Interface type is (.+)", "interface_type"),
    (
        r"Configured speed (\S+), actual (\S+), configured duplex (\S+), actual (\S+)",
        "configured_speed actual_speed configured_duplex actual_duplex",
    ),
    (r"Configured mdi mode (\S+), actual (\S+)", "configured_mdi_mode actual_mdi_mode"),
    (
        r"BPDU guard is (\S+), ROOT protect is (\S+)(?:, Designated protect is (\S+))?",
        "bpdu_guard root_protect designated_protect",
    ),
    (r"Link Error Dampening is (.+)", "link_error_dampening"),
    (
        r"STP configured to (\S+), priority is (\S+)(?:, mac-learning is (\S+))?",
        "stp priority mac_learning",
    ),
    (
        _OPENFLOW + r"(?:,\s+" + _FLOW + r")?",
        "openflow openflow_hybrid_mode " + _FLOW_KEYS,
    ),
    (_FLOW, _FLOW_KEYS),
    (r"Mirror (\S+), Monitor (\S+)(?: \((.+)\))?", "mirror monitor monitor_direction"),
    (r"Mac-notification is (.+)", "mac_notification"),
    (r"Port name is (.+)", "port_name"),
    (
        r"IPG MII (\S+) bits-time, IPG GMII (\S+) bits-time",
        "ipg_mii_bits_time ipg_gmii_bits_time",
    ),
    (r"Inter-Packet Gap \(IPG\) is (\S+) bit times", "ipg_bit_times"),
    (r"IP MTU (\S+) bytes", "ip_mtu_bytes"),
    (
        rf"(?:Internet address is ({IPV4_PREFIX}), )?MTU (\S+) bytes"
        r"(?:, encapsulation (\S+))?",
        "internet_address mtu_bytes encapsulation",
    ),
    (r"MMU Mode is (.+)", "mmu_mode"),
    (r"Relay Agent Information option: (.+)", "relay_agent_information_option"),
    (r"MAC Port Security: (.+)", "mac_port_security"),
)
_NUMBERS = (
    "ipg_mii_bits_time",
    "ipg_gmii_bits_time",
    "ipg_bit_times",
    "ip_mtu_bytes",
    "mtu_bytes",
)
_COUNTERS = (
    (
        r"(\S+) packets input, (\S+) bytes, (\S+) no buffer",
        "packets_input bytes_input no_buffer",
    ),
    (
        r"Received (\S+) broadcasts, (\S+) multicasts, (\S+) unicasts",
        "received_broadcasts received_multicasts received_unicasts",
    ),
    (
        r"(\S+) input errors, (\S+) CRC, (\S+) frame, (\S+) ignored",
        "input_errors crc frame ignored",
    ),
    (r"(\S+) runts, (\S+) giants", "runts giants"),
    (
        r"(\S+) packets output, (\S+) bytes, (\S+) underruns",
        "packets_output bytes_output underruns",
    ),
    (
        r"Transmitted (\S+) broadcasts, (\S+) multicasts, (\S+) unicasts",
        "transmitted_broadcasts transmitted_multicasts transmitted_unicasts",
    ),
    (r"(\S+) output errors, (\S+) collisions", "output_errors collisions"),
)
_RATE = (
    r"(\S+) second (input|output) rate: (\S+) bits/sec, (\S+) packets/sec, "
    r"([^%\s]+)% utilization"
)
_VLAN = (
    r"(?:Member of L2 VLAN ID (\S+)|Member of (\S+) L2 VLANs|"
    r"Not a Member of any VLAN)\s*, port is (.+?)(?: in Vlan (\S+))?, "
    r"port state is (.+)"
)
_TRUNK = (
    r"Member of (active|configured) trunk ports (\S+), "
    r"(primary port|Lag Interface) is (\S+)"
)
_QUEUES = {
    "Egress queues:": "egress_queues",
    "UC Egress queues:": "uc_egress_queues",
    "MC Egress queues:": "mc_egress_queues",
}


def _attributes(row: str) -> dict:
    for pattern, keys in _ATTRIBUTES:
        if match := re.fullmatch(pattern, row):
            return fields(row, keys, match.groups(), numbers=_NUMBERS)
    if row == "No port name":
        return {}
    if protected := re.fullmatch(r"Protected: (\S+)", row):
        return {"protected": flag(protected[1], row)} if populated(protected[1]) else {}
    if stacking := re.fullmatch(r"Stacking Port, port state is (.+)", row):
        return {"stacking_port": True, **fields(row, "port_state", stacking.groups())}
    if vlan := re.fullmatch(_VLAN, row):
        attributes = fields(
            row,
            "l2_vlan_id l2_vlan_count port_mode dual_mode_vlan port_state",
            vlan.groups(),
            numbers=("l2_vlan_id", "l2_vlan_count", "dual_mode_vlan"),
        )
        attributes["vlan_member"] = row.startswith("Member of")
        return attributes
    raise ValueError(f"Invalid interface detail: {row}")


def _trunk(row: str) -> dict:
    if empty := re.fullmatch(r"Not member of any (active|configured) trunks", row):
        return {empty[1] + "_trunk": Trunk(ports=[])}
    match = match_row(_TRUNK, row)
    trunk = Trunk(ports=[port(name, row) for name in match[2].split(",")])
    if match[3] == "primary port":
        trunk["primary_port"] = port(match[4], row)
    else:
        trunk["lag_interface"] = port(match[4], row)
    return {match[1] + "_trunk": trunk}


def _traffic(entry: dict, row: str) -> None:
    if rate := re.fullmatch(_RATE, row):
        keys = "interval_seconds bits_per_second packets_per_second"
        sample = fields(
            row, keys, (rate[1], rate[3], rate[4]), numbers=tuple(keys.split())
        )
        if populated(rate[5]):
            if not re.fullmatch(r"\d+(?:\.\d+)?", rate[5]):
                raise ValueError(f"Invalid utilization: {row}")
            sample["utilization_percent"] = float(rate[5])
        insert(entry, rate[2] + "_rate", sample, row)
        return
    for pattern, keys in _COUNTERS:
        if match := re.fullmatch(pattern, row):
            values = fields(row, keys, match.groups(), numbers=tuple(keys.split()))
            for key, value in values.items():
                insert(entry.setdefault("counters", {}), key, value, row)
            return
    raise ValueError(f"Invalid interface counter: {row}")


def _queues(rows: list[str]) -> dict[str, Queue]:
    take(rows, r"Queue counters\s+Queued packets\s+Dropped Packets")
    queues: dict[str, Queue] = {}
    while rows and rows[0][0].isdecimal():
        row = take(rows, r"(\d+)\s+(\S+)(?:\s+(\S+))?")
        keys = "queued_packets dropped_packets"
        queued, dropped = row.groups()[1:]
        # Both layouts right-align counts in two 20-character columns.
        if dropped is None and row.end(2) - row.end(1) > 20:
            queued, dropped = None, queued
        entry = cast(
            Queue, fields(row[0], keys, (queued, dropped), numbers=tuple(keys.split()))
        )
        insert(queues, row[1], entry, row[0])
    if not queues:
        raise ValueError(f"Missing egress queue rows: {rows[:1]}")
    return queues


def _drops(rows: list[str]) -> Drops:
    drops: dict = {}
    for label in ("High priority drop", "Low priority drop", "Total drop"):
        row = take(rows, label + r"\s+(\S+)")
        key = label.lower().replace(" ", "_")
        drops.update(fields(row[0], key, row.groups(), numbers=(key,)))
    return cast(Drops, drops)


def _interface(header: re.Match[str], rows: list[str]) -> Interface:
    entry = fields(header[0], "status line_protocol", header.groups()[1:])
    while rows:
        row = rows.pop(0)
        if row in _QUEUES:
            insert(entry, _QUEUES[row], _queues(rows), row)
        elif row == "Oversubscribed ingress drop counters:":
            insert(entry, "oversubscribed_ingress_drops", _drops(rows), row)
        elif (
            row[0].isdecimal()
            or row.startswith(("Received ", "Transmitted "))
            or not populated(row.split()[0])
        ):
            _traffic(entry, row)
        else:
            values = (
                _trunk(row)
                if row.startswith(
                    ("Member of active", "Member of configured", "Not member of any")
                )
                else _attributes(row)
            )
            for key, value in values.items():
                insert(entry, key, value, row)
    return cast(Interface, entry)


@register(OS.RUCKUS_FASTIRON, "show interfaces")
class ShowInterfacesParser(
    BaseParser[ShowInterfacesResult, "ShowInterfacesResultWithNulls"]
):
    """Parse 'show interfaces'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesResult:
        """Parse the output of 'show interfaces'."""
        interfaces: dict[str, Interface] = {}
        for header, rows in blocks(lines(output, cls.command), _HEADER):
            name = port(header[1], header[0])
            insert(interfaces, name, _interface(header, rows), header[0])
        return {"interfaces": interfaces}
