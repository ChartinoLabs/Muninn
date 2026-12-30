"""Parse IOS-XE 'show l2vpn evpn evi detail' output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    DomainId,
    Fields,
    add,
    interface,
    present,
    read_field,
    records,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import (
    Evi,
    InterfaceName,
    NeighborAddress,
    SchemaDoc,
    VlanId,
    VrfName,
)
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_evi_detail import (
        ShowL2vpnEvpnEviDetailResultWithNulls,
    )

ServiceInstance = Annotated[str, SchemaDoc("Ethernet service instance number.")]


class RouteCounts(TypedDict):
    """EVPN routes reported for a pseudoport or peer."""

    mac: NotRequired[int]
    mac_ip: NotRequired[int]
    imet: NotRequired[int]
    ead: NotRequired[int]
    smet: NotRequired[int]
    join_sync: NotRequired[int]
    leave_sync: NotRequired[int]


class PortDetail(TypedDict):
    """Designated forwarder state and local routes."""

    df_state: NotRequired[str]
    routes: NotRequired[RouteCounts]
    esi: NotRequired[str]


class Pseudoport(PortDetail):
    """Service instances on an interface or access VFI on a pseudowire."""

    service_instances: NotRequired[dict[ServiceInstance, PortDetail]]
    access_vfi: NotRequired[str]
    peer: NotRequired[str]
    vc: NotRequired[int]


class Irb(TypedDict):
    """IRB state and mode for each protocol."""

    ipv4_irb: NotRequired[str]
    ipv6_irb: NotRequired[str]


class Domain(Irb):
    """VLAN or bridge domain within an EVPN instance."""

    protected: NotRequired[str]
    ether_tag: NotRequired[int]
    bum_label: NotRequired[int]
    per_bd_label: NotRequired[int]
    bdi_label: NotRequired[int]
    state: NotRequired[str]
    flood_suppress: NotRequired[str]
    core_interface: NotRequired[str]
    access_interface: NotRequired[str]
    nve_interface: NotRequired[str]
    rmac: NotRequired[str]
    core_vlan: NotRequired[int]
    l2_vni: NotRequired[int]
    l3_vni: NotRequired[int]
    vtep_ip: NotRequired[str]
    secondary_vtep_ip: NotRequired[str]
    originating_router: NotRequired[str]
    mcast_ip: NotRequired[str]
    vrfs: NotRequired[dict[VrfName, Irb]]
    pseudoports: NotRequired[dict[InterfaceName, Pseudoport]]
    peers: NotRequired[dict[NeighborAddress, RouteCounts]]


class Instance(TypedDict):
    """EVPN instance settings and member domains."""

    type: NotRequired[str]
    rd: NotRequired[str]
    import_rts: NotRequired[list[str]]
    export_rts: NotRequired[list[str]]
    per_evi_label: NotRequired[int]
    state: NotRequired[str]
    replication_type: NotRequired[str]
    encapsulation: NotRequired[str]
    multihoming_aliasing: NotRequired[str]
    ip_local_learn: NotRequired[str]
    advertise_default_gateway: NotRequired[str]
    re_originate_rt5: NotRequired[str]
    advertise_multicast: NotRequired[str]
    ar_flood_suppress: NotRequired[str]
    advertise_mac_only: NotRequired[str]
    vlans: NotRequired[dict[VlanId, Domain]]
    bridge_domains: NotRequired[dict[DomainId, Domain]]


class ShowL2vpnEvpnEviDetailResult(TypedDict):
    """EVPN instances indexed by EVI."""

    evis: dict[Evi, Instance]


_INSTANCE: Fields = {
    "RD": ("rd", str),
    "Import-RTs": ("import_rts", str.split),
    "Export-RTs": ("export_rts", str.split),
    "Per-EVI Label": ("per_evi_label", int),
    "State": ("state", str),
    "Replication Type": ("replication_type", str),
    "Encapsulation": ("encapsulation", str),
    "Multihoming Aliasing": ("multihoming_aliasing", str),
    "IP Local Learn": ("ip_local_learn", str),
    "Adv. Def. Gateway": ("advertise_default_gateway", str),
    "Re-originate RT5": ("re_originate_rt5", str),
    "Adv. Multicast": ("advertise_multicast", str),
    "AR Flood Suppress": ("ar_flood_suppress", str),
    "Adv. MAC Only": ("advertise_mac_only", str),
}
_DOMAIN: Fields = {
    "Protected": ("protected", str),
    "Ethernet-Tag": ("ether_tag", int),
    "BUM Label": ("bum_label", int),
    "Per-BD Label": ("per_bd_label", int),
    "BDI Label": ("bdi_label", int),
    "State": ("state", str),
    "Flood Suppress": ("flood_suppress", str),
    "Core If": ("core_interface", interface),
    "Access If": ("access_interface", interface),
    "NVE If": ("nve_interface", interface),
    "RMAC": ("rmac", str),
    "Core Vlan": ("core_vlan", int),
    "L2 VNI": ("l2_vni", int),
    "L3 VNI": ("l3_vni", int),
    "VTEP IP": ("vtep_ip", str),
    "Sec. VTEP IP": ("secondary_vtep_ip", str),
    "Originating Router": ("originating_router", str),
    "MCAST IP": ("mcast_ip", str),
}
_IRB: Fields = {
    "IPv4 IRB": ("ipv4_irb", str),
    "IPv6 IRB": ("ipv6_irb", str),
}
_PORT = re.compile(
    rf"({INTERFACE_NAME}) (?:service instance (\d+)|"
    r"\(Access VFI (\S+): Peer (\S+), VC (\S+)\))"
    r"(?: \(DF state: (.+)\))?"
)


def _routes(line: str) -> RouteCounts:
    counts: dict[str, int] = {}
    names = {
        "MAC": "mac",
        "MAC/IP": "mac_ip",
        "IMET": "imet",
        "EAD": "ead",
        "SMET": "smet",
        "JOIN-SYNC": "join_sync",
        "LEAVE-SYNC": "leave_sync",
    }
    for part in line.removeprefix("Routes:").strip().split(", "):
        match = re.fullmatch(r"(\S+) (\S+)", part)
        if not match or match[2] not in names:
            raise ValueError(f"Invalid EVPN route counts: {line}")
        if present(match[1]):
            if not match[1].isdecimal():
                raise ValueError(f"Invalid EVPN route counts: {line}")
            add(counts, names[match[2]], int(match[1]), line)
    return cast(RouteCounts, counts)


def _wire(vfi: str, peer: str, vc: str, line: str) -> Pseudoport:
    wire = Pseudoport()
    if present(vfi):
        wire["access_vfi"] = vfi
    if present(peer):
        wire["peer"] = peer
    if present(vc):
        if not vc.isdecimal():
            raise ValueError(f"Invalid EVPN VC: {line}")
        wire["vc"] = int(vc)
    return wire


def _port(ports: dict[str, Pseudoport], line: str) -> PortDetail:
    match = _PORT.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid EVPN pseudoport: {line}")
    name, service, vfi, peer, vc, state = match.groups()
    name = interface(name)
    if service:
        port = ports.setdefault(name, {})
        detail = PortDetail()
        add(port.setdefault("service_instances", {}), service, detail, line)
    else:
        wire = _wire(vfi, peer, vc, line)
        add(ports, name, wire, line)
        detail = wire
    if state and present(state):
        detail["df_state"] = state
    return detail


def _pseudoports(rows: list[str]) -> dict[str, Pseudoport]:
    ports: dict[str, Pseudoport] = {}
    current = None
    for line in rows:
        if (
            current is not None
            and line.startswith("Routes:")
            and "routes" not in current
        ):
            current["routes"] = _routes(line)
        elif current is not None and line.startswith("ESI:") and "esi" not in current:
            value = line.removeprefix("ESI:").strip()
            if present(value):
                current["esi"] = value
        else:
            current = _port(ports, line)
    return ports


def _peers(rows: list[str]) -> dict[str, RouteCounts]:
    peers: dict[str, RouteCounts] = {}
    address = ""
    for line in rows:
        if address and line.startswith("Routes:"):
            peers[address] = _routes(line)
            address = ""
        else:
            try:
                ip_address(line)
            except ValueError as exc:
                raise ValueError(f"Invalid EVPN peer: {line}") from exc
            address = line
            add(peers, address, {}, line)
    return peers


def _domain(body: list[str]) -> Domain:
    values: dict[str, object] = {}
    sections: dict[str, list[str]] = {}
    vrfs: dict[str, dict[str, object]] = {}
    irb = values
    rows = None
    for line in body:
        if line in {"Pseudoports:", "Peers:"}:
            rows = []
            add(sections, line, rows, line)
        elif rows is not None:
            rows.append(line)
        elif line.startswith("VRF:"):
            name = line.removeprefix("VRF:").strip()
            irb = values
            if present(name):
                irb = {}
                add(vrfs, name, irb, line)
        elif line.partition(":")[0] in _IRB:
            read_field(irb, _IRB, line)
        else:
            read_field(values, _DOMAIN, line)
    if vrfs:
        values["vrfs"] = vrfs
    if "Pseudoports:" in sections:
        values["pseudoports"] = _pseudoports(sections["Pseudoports:"])
    if "Peers:" in sections:
        values["peers"] = _peers(sections["Peers:"])
    return cast(Domain, values)


def _instance(kind: str, body: list[str]) -> Instance:
    values: dict[str, object] = {}
    if present(kind):
        values["type"] = kind
    domains: dict[str, dict[str, list[str]]] = {}
    rows = None
    for line in body:
        if match := re.fullmatch(r"(Vlan|Bridge Domain):\s+(\d+)", line):
            key = "vlans" if match[1] == "Vlan" else "bridge_domains"
            rows = []
            add(domains.setdefault(key, {}), match[2], rows, line)
        elif rows is not None:
            rows.append(line)
        else:
            read_field(values, _INSTANCE, line)
    for key, members in domains.items():
        values[key] = {number: _domain(rows) for number, rows in members.items()}
    return cast(Instance, values)


@register(
    OS.CISCO_IOSXE,
    r"show l2vpn evpn evi (?P<evi>\d+) detail",
    doc_template="show l2vpn evpn evi <evi> detail",
)
@register(OS.CISCO_IOSXE, "show l2vpn evpn evi detail")
class ShowL2vpnEvpnEviDetailParser(
    BaseParser[ShowL2vpnEvpnEviDetailResult, "ShowL2vpnEvpnEviDetailResultWithNulls"]
):
    """Parse EVPN instance details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnEviDetailResult:
        """Collect each instance's settings, domains, pseudoports, and peers."""
        evis: dict[str, Instance] = {}
        for header, body in records(output, "EVPN instance:"):
            match = re.fullmatch(r"EVPN instance:\s+(\d+) \((.+)\)", header)
            if not match:
                raise ValueError(f"Invalid EVPN instance: {header}")
            add(evis, match[1], _instance(match[2], body), header)
        return {"evis": evis}
