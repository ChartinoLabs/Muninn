"""Parse HMM global settings and per-VLAN SVI state on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_fabric_forwarding_internal_svi_info import (
        ShowFabricForwardingInternalSviInfoResultWithNulls,
    )


class Svi(TypedDict):
    """SVI state, including the four values printed beside the state."""

    interface: str
    if_index: int
    interface_id: int
    state: str
    state_u: int
    state_r: int
    state_gu: int
    state_gn: int
    bd_id: int
    bd_state: str
    topology_id: int
    topology_flags: NotRequired[str]
    flags: str
    flag_mask: int
    vtep_ip: str
    suppress_arp: bool
    suppress_nd: bool
    mac: str
    ipv4_prefix: str
    ipv6_prefix: str
    vrf: str
    forward_mode: str
    hybrid_mode: bool
    advertise_gateway: bool
    ipv4_route_status: str
    ipv6_route_status: str
    fabric_control_segment: bool
    migration_enabled: bool
    migration_refcount: int
    migration_status: str
    adjacency_add_in_progress: bool


class ShowFabricForwardingInternalSviInfoResult(TypedDict):
    """Global HMM settings and counters followed by SVIs keyed by VLAN ID."""

    fabric_id: int
    conversational_learning: bool
    urib_aging_timeout: int
    u6rib_aging_timeout: int
    switch_role: str
    anycast_gateway_mac: str
    fabric_control_segment_notify: NotRequired[str]
    migration_count: int
    migration: bool
    forward_encap: str
    router_mac: str
    port_tracking: NotRequired[str]
    port_l2dci: NotRequired[str]
    esi_mh_state: str
    am_thread_halted: bool
    am_thread_count: int
    mgmt_rarp: int
    non_ether_packets: int
    non_rarp_packets: int
    hosts_same_mac_bd: int
    l2fm_lookup_pass: int
    l2fm_lookup_fail: int
    vlans: NotRequired[dict[VlanId, Svi]]


def _boolean(value: str) -> bool:
    """Reject unknown flags instead of silently mapping them to false."""
    return {"yes": True, "no": False, "true": True, "false": False}[value.lower()]


def _parts(pattern: str, value: str) -> tuple[str, ...]:
    """Split a compound value without losing the individual components."""
    match = re.fullmatch(pattern, value)
    if not match:
        raise ValueError(f"Unexpected HMM field: {value}")
    return match.groups()


def _svi(row: dict[str, str]) -> Svi:
    """Convert a single SVI block."""
    index, identifier = _parts(r"(0x\w+)\((\d+)\)", row["If_index"])
    state, u, r, gu, gn = _parts(
        r"(.+?)\((\d+)\|(\d+)\|(\d+)\|(\d+)\)", row["State(U|R|GU|GN)"]
    )
    bd, oper = _parts(r"(\d+)\((.+)\)", row["BD ID/Oper State"])
    topology, _, extra = row["L2RIB Topo-id(flags)"].partition("(")
    flags, mask = _parts(r"(.*?)\s*\((0x\w+)\)", row["Flags"])
    v4, v6 = _parts(r"IPv4 (.+),\s*IPv6 (.+)", row["SVI AMAC/IP Route Status"])
    enabled, count, status = _parts(
        r"(\w+)/(\d+)\s+\((.+)\)", row["Migration enabled/refcount"]
    )
    entry = Svi(
        interface=row["Svi Intf"],
        if_index=int(index, 16),
        interface_id=int(identifier),
        state=state,
        state_u=int(u),
        state_r=int(r),
        state_gu=int(gu),
        state_gn=int(gn),
        bd_id=int(bd),
        bd_state=oper,
        topology_id=int(topology),
        flags=flags,
        flag_mask=int(mask, 16),
        vtep_ip=row["L2RIB Vtep IP"],
        suppress_arp=_boolean(row["Suppress ARP"]),
        suppress_nd=_boolean(row["Suppress ND"]),
        mac=row["Mac addr"],
        ipv4_prefix=row["V4 prefix"],
        ipv6_prefix=row["V6 prefix"],
        vrf=row["Vrf name"],
        forward_mode=row["Forward Mode"],
        hybrid_mode=_boolean(row["Hybrid Mode Enabled"]),
        advertise_gateway=_boolean(row["Advertise Gateway Enabled"]),
        ipv4_route_status=v4,
        ipv6_route_status=v6,
        fabric_control_segment=_boolean(row["Fabric control seg"]),
        migration_enabled=_boolean(enabled),
        migration_refcount=int(count),
        migration_status=status,
        adjacency_add_in_progress=_boolean(row["AM Adjs add in progress"]),
    )
    if extra:
        entry["topology_flags"] = extra.removesuffix(")")
    return entry


def _global(fields: dict[str, str]) -> ShowFabricForwardingInternalSviInfoResult:
    """Decode global fields even when the selected VLAN has no HMM entry."""
    urib, u6rib = _parts(
        r"(\d+)/(\d+)\s+\(secs\)", fields["Urib/U6rib Conv Aging Timeout"]
    )
    halted, count = fields["AM thread halted/count"].split("/")
    passed, failed = fields["#L2FM Mac SDB lookup pass/fail"].split("/")
    result = ShowFabricForwardingInternalSviInfoResult(
        fabric_id=int(fields["Fabric id"]),
        conversational_learning=_boolean(fields["Conversational Learning"]),
        urib_aging_timeout=int(urib),
        u6rib_aging_timeout=int(u6rib),
        switch_role=fields["Switch role"],
        anycast_gateway_mac=fields["Anycast Gateway mac"],
        migration_count=int(fields["Migration count"]),
        migration=_boolean(fields["Migration"]),
        forward_encap=fields["Forward encap"],
        router_mac=fields["Router mac"],
        esi_mh_state=fields["ESI-MH State"],
        am_thread_halted=_boolean(halted),
        am_thread_count=int(count),
        mgmt_rarp=int(fields["#RARP on Mgmt intf"]),
        non_ether_packets=int(fields["#Recvd non Ether pkts"]),
        non_rarp_packets=int(fields["#Recvd non RARP pkts"]),
        hosts_same_mac_bd=int(fields["#Hosts with same mac-bd"]),
        l2fm_lookup_pass=int(passed),
        l2fm_lookup_fail=int(failed),
    )
    if fields["Fabric control segment/Notify"] != "-":
        result["fabric_control_segment_notify"] = fields[
            "Fabric control segment/Notify"
        ]
    if fields["Port tracking"] != "-":
        result["port_tracking"] = fields["Port tracking"]
    if fields["Port l2dci"] != "-":
        result["port_l2dci"] = fields["Port l2dci"]
    return result


@register(
    OS.CISCO_NXOS,
    r"show fabric forwarding internal svi-info(?: vlan (?P<vlan>\d+))?",
    doc_template="show fabric forwarding internal svi-info [vlan <vlan>]",
)
class ShowFabricForwardingInternalSviInfoParser(
    BaseParser[
        ShowFabricForwardingInternalSviInfoResult,
        "ShowFabricForwardingInternalSviInfoResultWithNulls",
    ]
):
    """Parse both the full table and the single VLAN command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VXLAN, ParserTag.VLAN})

    @classmethod
    def parse(cls, output: str) -> ShowFabricForwardingInternalSviInfoResult:
        """Split only on the first colon to retain IPv6 prefixes."""
        fields: dict[str, str] = {}
        rows: dict[str, dict[str, str]] = {}
        current = fields
        svi_section = False
        for line in output.splitlines():
            if line.strip() == "HMM SVI information":
                svi_section = True
            label, separator, value = line.partition(":")
            if not separator:
                continue
            label, value = label.strip(), value.strip()
            if label == "Svi Intf":
                (vlan,) = _parts(r"Vlan(\d+)", value)
                if vlan in rows:
                    raise ValueError(f"Duplicate SVI for VLAN {vlan}")
                current = rows[vlan] = {}
            current[label] = value
        try:
            result = _global(fields)
            if rows or svi_section:
                result["vlans"] = {vlan: _svi(row) for vlan, row in rows.items()}
        except KeyError as error:
            raise ValueError(f"Missing or invalid HMM field: {error}") from error
        return result
