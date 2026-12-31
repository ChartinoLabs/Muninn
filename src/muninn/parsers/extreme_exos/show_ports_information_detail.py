"""Parse Extreme EXOS 'show ports information detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    PORT,
    PORT_LIST,
    fields,
    insert,
    lines,
    number,
    port,
    sections,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_ports_information_detail import (
        ShowPortsInformationDetailResultWithNulls,
    )

VlanName = Annotated[str, SchemaDoc("VLAN name.")]
StpName = Annotated[str, SchemaDoc("Spanning tree domain name.")]
ProtocolName = Annotated[str, SchemaDoc("Protocol filter name.")]


class Vlan(TypedDict):
    """Tag type and limits for a VLAN on this port."""

    internal_tag: NotRequired[int]
    dot1q_tag: NotRequired[int]
    mac_limit: NotRequired[int | str]
    virtual_router: str
    port_specific_vlan_id: NotRequired[int]


class SpanningTree(TypedDict):
    """Spanning tree configuration and state."""

    configuration: str
    tag: NotRequired[str]
    mode: str
    state: str


class Protocol(TypedDict):
    """Protocol classification rule."""

    protocol: str
    match: NotRequired[str]


class FlowMask(TypedDict):
    """Source and destination masks in an IPFIX flow key."""

    sip: str
    dip: str


class PortDetail(TypedDict, total=False):
    """Port settings, link events, and protocol memberships."""

    description_string: str
    type: str
    random_early_drop: str
    admin_state: str
    link_state: str
    link_ups: int
    last_link_up: str
    link_downs: int
    last_link_down: str
    vlans: dict[VlanName, Vlan]
    stp: dict[StpName, SpanningTree]
    protocols: dict[ProtocolName, Protocol]
    trunking: str
    trunk_members: int
    trunk_algorithm: str
    members: str
    edp: str
    elsm: str
    ethernet_oam: str
    learning: str
    unicast_flooding: str
    multicast_flooding: str
    broadcast_flooding: str
    jumbo: str
    mtu: int
    rx_pause: str
    tx_pause: str
    priority_flow_control: str
    reflective_relay: str
    link_up_down_snmp_trap_filter_setting: str
    egress_port_rate: str
    broadcast_rate: str
    multicast_rate: str
    unknown_dest_mac_rate: str
    qos_profile: str
    ingress_rate_shaping: str
    ingress_iptos_examination: str
    ingress_802_1p_examination: str
    ingress_802_1p_inner_exam: str
    egress_iptos_replacement: str
    egress_802_1p_replacement: str
    netlogin: str
    netlogin_port_mode: str
    smart_redundancy: str
    software_redundant_port: str
    ipfix: str
    metering: str
    ipv4_flow_key_mask: FlowMask
    ipv6_flow_key_mask: FlowMask
    far_end_fault_indication: str
    shared_packet_buffer: str
    vman_cep_egress_filtering: str
    isolation: str
    ptp_configured: str
    time_stamping_mode: str
    synchronous_ethernet: str
    dynamic_vlan_uplink: str
    vm_tracking_dynamic_vlans: str


class ShowPortsInformationDetailResult(TypedDict):
    """Detailed ports grouped by virtual router."""

    virtual_routers: dict[VrfName, dict[InterfaceName, PortDetail]]


_VLAN = re.compile(
    r"Name: (\S+), (Internal|802\.1Q) Tag = (\S+), MAC-limit = (\S+), "
    r"Virtual router:\s+(\S+)"
)
_STP = re.compile(r"(\S+)\((\S+)\), Tag=(\S+), Mode=(\S+), State=(\S+)")
_PROTOCOL = re.compile(r"Name: (\S+)\s+Protocol:\s+(\S+)(?:\s+(.+))?")
_MASK = re.compile(r"(IPv[46]) Flow Key Mask:\s+SIP:\s+(\S+)\s+DIP:\s+(\S+)")
_COMPOUND = (
    re.compile(r"Link Ups:\s+(?P<link_ups>\S+)(?:\s+Last:\s*(?P<last_link_up>.*))?"),
    re.compile(
        r"Link Downs:\s+(?P<link_downs>\S+)(?:\s+Last:\s*(?P<last_link_down>.*))?"
    ),
    re.compile(r"Jumbo:\s+(?P<jumbo>\S+), MTU=\s*(?P<mtu>\S+)"),
    re.compile(
        r"Flow Control:\s+Rx-Pause:\s+(?P<rx_pause>\S+)\s+Tx-Pause:\s+(?P<tx_pause>\S+)"
    ),
    re.compile(r"IPFIX:\s+(?P<ipfix>\S+)\s+Metering:\s+(?P<metering>.+)"),
)


def _vlans(rows: list[str]) -> dict[str, Vlan]:
    vlans: dict[str, Vlan] = {}
    while rows and (match := _VLAN.fullmatch(rows[0])):
        row = rows.pop(0)
        tag = "internal_tag" if match[2] == "Internal" else "dot1q_tag"
        entry = cast(Vlan, fields(row, {tag: match[3]}, numbers=(tag,)))
        entry["virtual_router"] = match[5]
        if populated(limit := match[4]):
            entry["mac_limit"] = int(limit) if limit.isdecimal() else limit
        if rows and (
            specific := re.fullmatch(r"Port-specific VLAN ID:\s+(\S+)", rows[0])
        ):
            detail = rows.pop(0)
            if populated(specific[1]):
                entry["port_specific_vlan_id"] = number(specific[1], detail)
        insert(vlans, match[1], entry, row)
    return vlans


def _stp(rows: list[str]) -> dict[str, SpanningTree]:
    entries: dict[str, SpanningTree] = {}
    while rows and (match := _STP.fullmatch(rows[0])):
        entry = SpanningTree(configuration=match[2], mode=match[4], state=match[5])
        if populated(tag := match[3].strip("()")):
            entry["tag"] = tag
        insert(entries, match[1], entry, rows.pop(0))
    return entries


def _protocols(rows: list[str]) -> dict[str, Protocol]:
    entries: dict[str, Protocol] = {}
    while rows and (match := _PROTOCOL.fullmatch(rows[0])):
        entry = Protocol(protocol=match[2])
        if populated(match[3]):
            entry["match"] = match[3]
        insert(entries, match[1], entry, rows.pop(0))
    return entries


_SECTIONS = {
    "VLAN cfg:": ("vlans", _vlans),
    "STP cfg:": ("stp", _stp),
    "Protocol:": ("protocols", _protocols),
}


def _simple(row: str) -> dict[str, object]:
    label, sep, value = row.partition(":")
    key = re.sub(r"[-./ ]", "_", label.strip().lower())
    if not sep or PortDetail.__annotations__.get(key) is not str:
        raise ValueError(f"Invalid port field: {row}")
    if (
        (key == "trunking" and "members using" in value)
        or (key == "jumbo" and "MTU" in value)
        or (key == "ipfix" and "Metering" in value)
    ):
        raise ValueError(f"Malformed compound field: {row}")
    value = value.strip().strip('"')
    if not populated(value) or value == "None configured":
        return {}
    return {key: port(value) if key == "members" else value}


def _continuation(row: str, rows: list[str]) -> str:
    if (
        row.startswith("Trunking:")
        and "members using algorithm" in row
        and not row.endswith(" algorithm")
    ):
        if not rows or rows[0] != "algorithm":
            raise ValueError(
                f"Missing algorithm continuation for {row} near {rows[:1]}"
            )
        return row + " " + rows.pop(0)
    if (
        row.startswith(("IPv4 Flow Key Mask:", "IPv6 Flow Key Mask:"))
        and "DIP:" not in row
    ):
        if not rows or not rows[0].startswith("DIP:"):
            raise ValueError(f"Missing DIP for {row} near {rows[:1]}")
        return row + " " + rows.pop(0)
    return row


def _field(row: str, rows: list[str]) -> dict[str, object]:
    if row in _SECTIONS:
        key, parse = _SECTIONS[row]
        entries = parse(rows)
        if not entries:
            raise ValueError(f"Missing entries for {row} near {rows[:1]}")
        return {key: entries}
    row = _continuation(row, rows)
    if match := re.fullmatch(
        r"Trunking:\s+(.+?) with (\S+) members using algorithm (.+) algorithm", row
    ):
        return dict(
            fields(
                row,
                {
                    "trunking": match[1],
                    "trunk_members": match[2],
                    "trunk_algorithm": match[3],
                },
                numbers=("trunk_members",),
            )
        )
    if match := _MASK.fullmatch(row):
        return {
            match[1].lower() + "_flow_key_mask": FlowMask(sip=match[2], dip=match[3])
        }
    for pattern in _COMPOUND:
        if match := pattern.fullmatch(row):
            return dict(
                fields(
                    row, match.groupdict(), numbers=("mtu", "link_ups", "link_downs")
                )
            )
    return _simple(row)


@register(
    OS.EXTREME_EXOS,
    rf"show ports (?P<ports>mgmt|{PORT_LIST}) information detail",
    doc_template="show ports <ports> information detail",
)
@register(OS.EXTREME_EXOS, "show ports information detail")
class ShowPortsInformationDetailParser(
    BaseParser[
        ShowPortsInformationDetailResult, "ShowPortsInformationDetailResultWithNulls"
    ]
):
    """Parse 'show ports information detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowPortsInformationDetailResult:
        """Parse the output of 'show ports information detail'."""
        groups = sections([row.strip() for row in lines(output)], rf"Port:\s*({PORT})")
        routers: dict[str, dict[str, PortDetail]] = {}
        for name, rows in groups:
            entry: dict[str, object] = {}
            router = None
            while rows:
                row = rows.pop(0)
                if match := re.fullmatch(r"Virtual-router:\s+(\S+)", row):
                    if router is not None:
                        raise ValueError(f"Duplicate virtual router: {row}")
                    router = match[1]
                else:
                    for key, value in _field(row, rows).items():
                        insert(entry, key, value, row)
            if not router:
                raise ValueError(f"Missing virtual router for port {name}")
            insert(
                routers.setdefault(router, {}),
                port(name),
                cast(PortDetail, entry),
                name,
            )
        return {"virtual_routers": routers}
