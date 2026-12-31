"""Parse Brocade NetIron 'show interfaces' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    blocks,
    cells,
    fields,
    insert,
    lines,
    port,
)
from muninn.patterns import IPV4_PREFIX, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_interfaces import (
        ShowInterfacesResultWithNulls,
    )


class Rate(TypedDict, total=False):
    """Traffic rate and utilization over a printed interval."""

    interval_seconds: int
    bits_per_second: int
    packets_per_second: int
    utilization_percent: float


class Counters(TypedDict, total=False):
    """Packet, byte, error, and network processor counters."""

    input_packets: int
    input_bytes: int
    no_buffer: int
    input_broadcasts: int
    input_multicasts: int
    input_unicasts: int
    input_errors: int
    crc: int
    frame: int
    ignored: int
    runts: int
    giants: int
    np_received_packets: int
    sent_to_tm_packets: int
    np_ingress_dropped_packets: int
    output_packets: int
    output_bytes: int
    underruns: int
    output_broadcasts: int
    output_multicasts: int
    output_unicasts: int
    output_errors: int
    collisions: int
    np_transmitted_packets: int
    received_from_tm_packets: int


class Trunk(TypedDict):
    """Membership and port role for an active or configured trunk."""

    member: bool
    ports: NotRequired[list[str]]
    role: NotRequired[str]


class Interface(TypedDict):
    """Physical or logical interface details."""

    status: NotRequired[str]
    line_protocol: NotRequired[str]
    stp_root_guard: NotRequired[str]
    stp_bpdu_guard: NotRequired[str]
    hardware: NotRequired[str]
    mac_address: NotRequired[str]
    bia: NotRequired[str]
    configured_speed: NotRequired[str]
    actual_speed: NotRequired[str]
    configured_duplex: NotRequired[str]
    actual_duplex: NotRequired[str]
    control_vlan: NotRequired[int]
    l2_vlan_count: NotRequired[int]
    vlan_id: NotRequired[int]
    vlan_membership: NotRequired[str]
    port_mode: NotRequired[str]
    port_state: NotRequired[str]
    stp: NotRequired[str]
    priority: NotRequired[str]
    flow_control: NotRequired[str]
    priority_force: NotRequired[str]
    drop_precedence_level: NotRequired[int]
    drop_precedence_force: NotRequired[str]
    dhcp_snooping_trust: NotRequired[str]
    mirror: NotRequired[str]
    monitor: NotRequired[str]
    lacp_bpdu_forwarding: NotRequired[str]
    lldp_bpdu_forwarding: NotRequired[str]
    active_trunk: NotRequired[Trunk]
    configured_trunk: NotRequired[Trunk]
    port_name: NotRequired[str]
    receive_all_vlan_packets_for_pbr: NotRequired[bool]
    mtu_bytes: NotRequired[int]
    ip_mtu_bytes: NotRequired[int]
    encapsulation: NotRequired[str]
    openflow: NotRequired[str]
    openflow_index: NotRequired[int]
    cluster_l2_protocol_forwarding: NotRequired[str]
    input_rate: NotRequired[Rate]
    output_rate: NotRequired[Rate]
    counters: NotRequired[Counters]
    type: NotRequired[str]
    internet_address: NotRequired[str]


class ShowInterfacesResult(TypedDict):
    """Interface status, settings, and traffic statistics."""

    interfaces: dict[InterfaceName, Interface]


_ATTRIBUTES = {
    r"STP Root Guard is (\S+), STP BPDU Guard is (\S+)": (
        "stp_root_guard",
        "stp_bpdu_guard",
    ),
    rf"Hardware is ([^,]+)(?:, address is ({MAC_ADDRESS}) \(bia ({MAC_ADDRESS})\))?": (
        "hardware",
        "mac_address",
        "bia",
    ),
    r"Configured speed (\S+), actual (\S+), configured duplex (\S+), actual (\S+)": (
        "configured_speed",
        "actual_speed",
        "configured_duplex",
        "actual_duplex",
    ),
    r"Member of Control VLAN (\S+), (?:(\S+) L2 VLAN\(S\)|VLAN (\S+)) "
    r"\((.+?)\), port is in (\S+) mode, port state is (.+)": (
        "control_vlan",
        "l2_vlan_count",
        "vlan_id",
        "vlan_membership",
        "port_mode",
        "port_state",
    ),
    r"STP configured to (\S+), Priority is (\S+), flow control (.+)": (
        "stp",
        "priority",
        "flow_control",
    ),
    r"Priority force (\S+), Drop precedence level (\S+), Drop precedence force (.+)": (
        "priority_force",
        "drop_precedence_level",
        "drop_precedence_force",
    ),
    r"dhcp-snooping-trust configured to (.+)": ("dhcp_snooping_trust",),
    r"mirror (\S+), monitor (.+)": ("mirror", "monitor"),
    r"LACP BPDU Forwarding:\s*(.+)": ("lacp_bpdu_forwarding",),
    r"LLDP BPDU Forwarding:\s*(.+)": ("lldp_bpdu_forwarding",),
    r"(?:Port name is (.+)|No port name)": ("port_name",),
    r"MTU (\S+) bytes, encapsulation (.+)": ("mtu_bytes", "encapsulation"),
    r"Openflow: (\S+), Openflow Index (\S+)": ("openflow", "openflow_index"),
    r"Cluster L2 protocol forwarding (.+)": ("cluster_l2_protocol_forwarding",),
    r"Type is (.+) \(Vlan Id: (\S+)\)": ("type", "type_vlan_id"),
    r"Vlan id: (\S+)": ("vlan_id",),
    rf"(?:Internet address is ({IPV4_PREFIX}), )?"
    r"IP MTU (\S+) bytes, encapsulation (.+)": (
        "internet_address",
        "ip_mtu_bytes",
        "encapsulation",
    ),
}
_NUMBERS = (
    "control_vlan",
    "l2_vlan_count",
    "vlan_id",
    "type_vlan_id",
    "drop_precedence_level",
    "mtu_bytes",
    "openflow_index",
    "ip_mtu_bytes",
)
_COUNTERS = {
    r"(\S+) packets input, (\S+) bytes, (\S+) no buffer": (
        "input_packets",
        "input_bytes",
        "no_buffer",
    ),
    r"Received (\S+) broadcasts, (\S+) multicasts, (\S+) unicasts": (
        "input_broadcasts",
        "input_multicasts",
        "input_unicasts",
    ),
    r"(\S+) input errors, (\S+) CRC, (\S+) frame, (\S+) ignored": (
        "input_errors",
        "crc",
        "frame",
        "ignored",
    ),
    r"(\S+) runts, (\S+) giants": ("runts", "giants"),
    r"NP received (\S+) packets, Sent to TM (\S+) packets": (
        "np_received_packets",
        "sent_to_tm_packets",
    ),
    r"NP Ingress dropped (\S+) packets": ("np_ingress_dropped_packets",),
    r"(\S+) packets output, (\S+) bytes, (\S+) underruns": (
        "output_packets",
        "output_bytes",
        "underruns",
    ),
    r"Transmitted (\S+) broadcasts, (\S+) multicasts, (\S+) unicasts": (
        "output_broadcasts",
        "output_multicasts",
        "output_unicasts",
    ),
    r"(\S+) output errors, (\S+) collisions": ("output_errors", "collisions"),
    r"NP transmitted (\S+) packets, Received from TM (\S+) packets": (
        "np_transmitted_packets",
        "received_from_tm_packets",
    ),
}
_DETAILS = _ATTRIBUTES | _COUNTERS
_COUNTER_NAMES = tuple(name for keys in _COUNTERS.values() for name in keys)
_RATE = re.compile(
    r"(\S+) second (input|output) rate: (\S+) bits/sec, "
    rf"(\S+) packets/sec, (\d+(?:\.\d+)?|{MISSING})% utilization"
)
_TRUNK = re.compile(
    r"Member of (active|configured) trunk ports (\d+/\d+(?:, \d+/\d+)*), (.+) port"
)


def _special(entry: Interface, row: str) -> bool:
    if rate := _RATE.fullmatch(row):
        keys = ("interval_seconds", "bits_per_second", "packets_per_second")
        value = cast(Rate, cells(row, keys, (rate[1], rate[3], rate[4]), numbers=keys))
        if populated(rate[5]):
            value["utilization_percent"] = float(rate[5])
        insert(cast(dict, entry), rate[2] + "_rate", value, row)
    elif trunk := _TRUNK.fullmatch(row):
        details = Trunk(
            member=True,
            ports=[port(name) for name in trunk[2].split(", ")],
            role=trunk[3],
        )
        insert(cast(dict, entry), trunk[1] + "_trunk", details, row)
    elif absent := re.fullmatch(r"Not member of any (active|configured) trunks", row):
        insert(cast(dict, entry), absent[1] + "_trunk", Trunk(member=False), row)
    elif pbr := re.fullmatch(
        r"Port is (not )?enabled to receive all vlan packets for pbr", row
    ):
        insert(cast(dict, entry), "receive_all_vlan_packets_for_pbr", not pbr[1], row)
    else:
        return False
    return True


def _interface(header: re.Match[str], rows: list[str]) -> Interface:
    entry = cast(
        Interface, cells(header[0], ("status", "line_protocol"), (header[2], header[3]))
    )
    details = (row for row in rows if not _special(entry, row))
    data = fields(details, _DETAILS, numbers=_NUMBERS + _COUNTER_NAMES)
    counters = {name: data.pop(name) for name in _COUNTER_NAMES if name in data}
    if counters:
        entry["counters"] = cast(Counters, counters)
    # A virtual interface reports its VLAN ID on two separate lines.
    if "type_vlan_id" in data:
        vlan_id = data.pop("type_vlan_id")
        if data.setdefault("vlan_id", vlan_id) != vlan_id:
            raise ValueError(f"Inconsistent VLAN IDs: {rows}")
    cast(dict, entry).update(data)
    return entry


@register(OS.BROCADE_NETIRON, "show interfaces")
class ShowInterfacesParser(
    BaseParser[ShowInterfacesResult, "ShowInterfacesResultWithNulls"]
):
    """Parse 'show interfaces'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesResult:
        """Parse the output of 'show interfaces'."""
        interfaces: dict[str, Interface] = {}
        for header, rows in blocks(
            lines(output, cls.command), r"(\S+\d) is (.+?), line protocol is (.+)"
        ):
            insert(interfaces, port(header[1]), _interface(header, rows), header[0])
        return {"interfaces": interfaces}
