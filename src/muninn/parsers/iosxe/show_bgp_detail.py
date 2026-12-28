"""Parse IOS-XE BGP route detail scoped to one address family."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._bgp import MISSING, NUMBER, RD, VRF, bgp_lines, present
from muninn.parsers.iosxe.show_bgp_all_detail import (
    _NEXT_HOP_RE,
    _RD_RE,
    _RX_TX_RE,
    PathEntry,
    RouteDistinguisher,
    _parse_single_attribute,
    _path_from_hop,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_detail import ShowBgpDetailResultWithNulls


DetailedRoute = Annotated[str, SchemaDoc("IP prefix, VPLS VE block, or EVPN route.")]


class PmsiAttribute(TypedDict):
    """Multicast tunnel attributes."""

    flags: str
    tunnel_type: str
    length: NotRequired[int]
    vni: NotRequired[int]
    tunnel_identifier: str


class LocalIrbVtep(TypedDict, total=False):
    """Local IRB VXLAN VTEP information."""

    vrf: str
    l3_vni: int
    local_router_mac: str
    core_irb_interface: str
    vtep_ip: str
    sec_vtep_ip: str


class LocalVtep(TypedDict, total=False):
    """Local VXLAN endpoint of an imported route."""

    vrf: str
    vni: int
    local_router_mac: str
    encap: int
    vtep_ip: str
    bdi: str


class RemoteVxlan(TypedDict, total=False):
    """Remote VXLAN forwarding information."""

    topoid: str
    vrf: str
    remote_router_mac: str
    encap: int
    egress_vni: int
    rtep: str


class DetailPath(PathEntry, total=False):
    """Path attributes printed in VPN and EVPN route detail."""

    received_and_used: bool
    received_from_rr_client: bool
    imported_safety_path: bool
    local: bool
    multipath_oldest: bool
    evpn_label1: int
    evpn_label2: int
    vni_label: int
    mpls_vpn_label: int
    received_label: int
    local_label: int
    igmp_mld: str
    pmsi_attribute: PmsiAttribute
    local_irb_vxlan_vtep: LocalIrbVtep
    local_vxlan_vtep: LocalVtep
    remote_vxlan: RemoteVxlan
    recursive_via: str
    net: str
    path: str
    pathext: str
    exp_net: str
    net_flags: str
    path_flags: str
    pathext_flags: str
    attribute: str
    ref: int
    binding_sid: int
    binding_sid_color: int
    binding_sid_state: str
    agi_version: int
    ve_block_size: int
    label_base: int


class RouteEntry(TypedDict, total=False):
    """Route header and ordered path details."""

    version: int
    paths_available: int
    best_path: int
    table: str
    no_best_path: bool
    no_table: bool
    not_advertised_to_any_peer: bool
    advertised_to_update_groups: list[int]
    flag: str
    multipath: str
    additional_path: bool
    paths: list[DetailPath]


class RdEntry(TypedDict):
    """Detailed routes sharing a route distinguisher."""

    rd: str
    default_vrf: NotRequired[str]
    routes: dict[DetailedRoute, RouteEntry]


class ShowBgpDetailResult(TypedDict):
    """Route detail when the CLI omits the address family heading."""

    route_distinguishers: dict[RouteDistinguisher, RdEntry]


_PMSI = re.compile(
    r"PMSI Attribute: Flags:(\S+), Tunnel type:(\S+), "
    rf"length ({NUMBER}), vni:({NUMBER})"
    r" tunnel identifier: (.+)"
)
_ATTRIBUTES = (
    re.compile(
        rf"EVPN ESI: (?P<evpn_esi>\S+), Label1 (?P<evpn_label1>{NUMBER})"
        rf"(?:, Label2 (?P<evpn_label2>{NUMBER}))?"
    ),
    re.compile(
        r"EVPN ESI: (?P<evpn_esi>\S+), Gateway Address: (?P<gateway_address>\S+), "
        rf"(?:local vtep: (?P<local_vtep>\S+), )?VNI Label (?P<vni_label>{NUMBER}), "
        rf"MPLS VPN Label (?P<mpls_vpn_label>{NUMBER})"
    ),
    re.compile(
        rf"Rcvd Label: (?P<received_label>{NUMBER}), "
        rf"Local Label: (?P<local_label>{NUMBER})"
    ),
    re.compile(r"IGMP/MLD (?P<igmp_mld>.+)"),
    re.compile(
        rf"AGI version\((?P<agi_version>{NUMBER})\), "
        rf"VE Block Size\((?P<ve_block_size>{NUMBER})\)"
        rf" Label Base\((?P<label_base>{NUMBER})\)"
    ),
    re.compile(
        rf"binding SID: (?P<binding_sid>{NUMBER}) "
        rf"\(color - (?P<binding_sid_color>{NUMBER})\)"
        r" \(state - (?P<binding_sid_state>.+)\)"
    ),
    re.compile(
        r"net: (?P<net>\S+), path: (?P<path>\S+), pathext: (?P<pathext>\S+)"
        r"(?:, exp_net: (?P<exp_net>\S+))?"
    ),
    re.compile(
        r"flags: net: (?P<net_flags>\S+), path: (?P<path_flags>\S+), "
        r"pathext: (?P<pathext_flags>\S+)"
    ),
    re.compile(rf"attribute: (?P<attribute>\S+), ref: (?P<ref>{NUMBER})"),
)
_NUMERIC = {
    "evpn_label1",
    "evpn_label2",
    "vni_label",
    "mpls_vpn_label",
    "received_label",
    "local_label",
    "agi_version",
    "ve_block_size",
    "label_base",
    "binding_sid",
    "binding_sid_color",
    "ref",
    "encap",
    "vni",
    "egress_vni",
}
_CONTINUATION = re.compile(
    r"(?:RT:|Color:|0x[\dA-Fa-f]+:|Router MAC:|MVPN VRF:|EVPN DEF GW:)\S+.*"
)


def _vtep(line: str, vtep: LocalIrbVtep) -> bool:
    if match := re.fullmatch(rf"vrf:(.+), l3-vni:({NUMBER})", line):
        if match[1] != "not found" and present(match[1]):
            vtep["vrf"] = match[1]
        if match[2].isdigit():
            vtep["l3_vni"] = int(match[2])
    elif match := re.fullmatch(r"local router mac:(\S+)", line):
        vtep["local_router_mac"] = match[1]
    elif match := re.fullmatch(r"core-irb interface:(.+)", line):
        if match[1] != "(not found)" and present(match[1]):
            vtep["core_irb_interface"] = canonical_interface_name(
                match[1], os=OS.CISCO_IOSXE
            )
    elif match := re.fullmatch(r"vtep-ip:(\S+)", line):
        vtep["vtep_ip"] = match[1]
    elif match := re.fullmatch(r"sec-vtep-ip:(\S+)", line):
        if present(match[1]):
            vtep["sec_vtep_ip"] = match[1]
    else:
        return False
    return True


_LOCAL_VXLAN = (
    re.compile(rf"vrf:(?P<vrf>\S+), vni:(?P<vni>{NUMBER})"),
    re.compile(r"local router mac:(?P<local_router_mac>\S+)"),
    re.compile(rf"encap:(?P<encap>{NUMBER})"),
    re.compile(r"vtep-ip:(?P<vtep_ip>\S+)"),
    re.compile(r"bdi:(?P<bdi>\S+)"),
)
_REMOTE_VXLAN = (
    re.compile(r"Topoid (?P<topoid>\S+)\(vrf (?P<vrf>\S+)\)"),
    re.compile(r"Remote Router MAC:(?P<remote_router_mac>\S+)"),
    re.compile(rf"Encap (?P<encap>{NUMBER})"),
    re.compile(rf"Egress VNI (?P<egress_vni>{NUMBER})"),
    re.compile(r"RTEP (?P<rtep>\S+)"),
)


def _named_attribute(
    line: str, patterns: tuple[re.Pattern[str], ...], target: dict[str, object]
) -> bool:
    for pattern in patterns:
        if not (match := pattern.fullmatch(line)):
            continue
        for key, value in match.groupdict().items():
            if not present(value):
                continue
            if key in target:
                raise ValueError(f"Duplicate BGP path attribute: {line}")
            if key == "bdi":
                value = canonical_interface_name(value, os=OS.CISCO_IOSXE)
            target[key] = int(value) if key in _NUMERIC else value
        return True
    return False


def _vxlan_attribute(line: str, path: DetailPath) -> bool:
    if "remote_vxlan" in path:
        return _named_attribute(
            line, _REMOTE_VXLAN, cast(dict[str, object], path["remote_vxlan"])
        )
    if "local_vxlan_vtep" in path:
        return _named_attribute(
            line, _LOCAL_VXLAN, cast(dict[str, object], path["local_vxlan_vtep"])
        )
    return False


def _vpn_attribute(line: str, path: DetailPath) -> bool:
    if line == "Local vxlan vtep:":
        path["local_vxlan_vtep"] = {}
        return True
    if line == "Remote VxLAN:":
        path["remote_vxlan"] = {}
        return True
    if line == "Local irb vxlan vtep:":
        path["local_irb_vxlan_vtep"] = {}
        return True
    if "local_irb_vxlan_vtep" in path and _vtep(line, path["local_irb_vxlan_vtep"]):
        return True
    if match := _PMSI.fullmatch(line):
        path["pmsi_attribute"] = PmsiAttribute(
            flags=match[1],
            tunnel_type=match[2],
            tunnel_identifier=match[5],
        )
        if match[3].isdigit():
            path["pmsi_attribute"]["length"] = int(match[3])
        if match[4].isdigit():
            path["pmsi_attribute"]["vni"] = int(match[4])
        return True
    return _named_attribute(line, _ATTRIBUTES, cast(dict[str, object], path))


def _origin_flags(line: str, path: DetailPath) -> None:
    # Common origin flags are already handled by the all-family parser.
    known = {
        "valid",
        "invalid",
        "not valid",
        "internal",
        "external",
        "sourced",
        "best",
        "not best",
        "atomic-aggregate",
        "multipath",
    }
    for token in line.split(",")[1:]:
        flag = token.strip()
        if flag == "local":
            path["local"] = True
        elif flag == "multipath(oldest)":
            path["multipath_oldest"] = True
        elif flag not in known and not re.fullmatch(
            r"(metric|localpref|weight) \d+", flag
        ):
            path.setdefault("origin_flags", []).append(flag)


def _attribute(line: str, path: DetailPath, seen: set[str]) -> None:
    if "extended_community" in path and _CONTINUATION.fullmatch(line):
        path["extended_community"] += " " + line
        return
    # Each attribute has a distinct heading. Wrapped communities are one field.
    heading = line.split()[0].partition(":")[0]
    if _vxlan_attribute(line, path):
        return
    if heading in seen:
        raise ValueError(f"Duplicate BGP path attribute: {line}")
    seen.add(heading)
    if via := re.fullmatch(
        r"((?:Originator:|Extended Community:).+?)\s*,\s*recursive-via-(\S+)", line
    ):
        line = via[1]
        if "recursive_via" in path:
            raise ValueError(f"Duplicate recursion: {via[0]}")
        if present(via[2]):
            path["recursive_via"] = via[2]
    _read_attribute(line, path)


def _read_attribute(line: str, path: DetailPath) -> None:
    if line.startswith("rx pathid:"):
        if not (ids := _RX_TX_RE.fullmatch(line)):
            raise ValueError(f"Invalid path IDs: {line}")
        if present(ids[1]):
            path["rx_pathid"] = ids[1]
        if present(ids[2]):
            path["tx_pathid"] = ids[2]
        return
    if line.startswith("Origin "):
        line = re.sub(rf",\s*(?:metric|localpref|weight) {MISSING}(?=,|$)", "", line)

    if not line.startswith("EVPN ESI:") and _parse_single_attribute(line, path):
        if line.startswith("Origin "):
            _origin_flags(line, path)
    elif not _vpn_attribute(line, path):
        raise ValueError(f"Invalid BGP path attribute: {line}")


_SOURCE = re.compile(
    rf"(?:Local|\d+(?:\.\d+)?(?:\s+\d+(?:\.\d+)?)*|{MISSING})"
    r"(?:, \(aggregated by \d+(?:\.\d+)? \S+\))?"
    r"(?:, (?:\(received-only\)|\(received & used\)|\(Received from a RR-client\)"
    r"|imported (?:safety )?path from \S+(?: \([^)]+\))?))?"
)
_EPOCH = re.compile(rf"Refresh Epoch ({NUMBER})")


def _source(source: str, hop: re.Match[str]) -> DetailPath:
    if not _SOURCE.fullmatch(source):
        raise ValueError(f"Invalid BGP path source: {source}")
    # The all-family reader treats a leading bracket as an RD. In an EVPN
    # NLRI the first bracket is the route type, and is part of the prefix.
    common, _, evpn = source.partition(", imported path from [")
    common = common.replace("imported safety path from", "imported path from")
    path = DetailPath(**_path_from_hop(hop, common))
    if not present(path.get("as_path")):
        path.pop("as_path", None)
    if evpn:
        prefix, _, scope = evpn.partition(" ")
        path["imported_from_prefix"] = "[" + prefix
        if scope:
            path["imported_from_scope"] = scope.strip("()")
    if path.get("imported_from_prefix") == "base":
        del path["imported_from_prefix"]
        path["imported_from_scope"] = "base"
    if "(received & used)" in source:
        path["received_and_used"] = True
    if "(Received from a RR-client)" in source:
        path["received_from_rr_client"] = True
    if "imported safety path from" in source:
        path["imported_safety_path"] = True
    return path


def _next_hop(line: str) -> re.Match[str] | None:
    return _NEXT_HOP_RE.fullmatch(re.sub(rf" \(metric {MISSING}\)", "", line))


def _path(lines: list[str], index: int) -> tuple[DetailPath, int]:
    epoch = _EPOCH.fullmatch(lines[index].strip())
    if epoch:
        index += 1
    if index + 1 >= len(lines):
        raise ValueError(f"Expected BGP path: {lines[index - 1 :]!r}")
    source = lines[index].strip()
    hop = _next_hop(lines[index + 1])
    if not hop:
        raise ValueError(f"Invalid BGP next hop after {source}: {lines[index + 1]}")
    path = _source(source, hop)
    if epoch and epoch[1].isdigit():
        path["refresh_epoch"] = int(epoch[1])
    index += 2
    seen: set[str] = set()
    while index < len(lines):
        line = lines[index].strip()
        if line.startswith(
            ("Refresh Epoch", "Route Distinguisher:", "BGP routing table entry")
        ) or _SOURCE.fullmatch(line):
            break
        _attribute(line, path, seen)
        index += 1
    return path, index


_VPN = re.compile(r"([\d.]+:\d+):(\S+)")
_EVPN = re.compile(r"\[\d+\]\[([^\]]+)\]\S+")


def _route_key(raw: str) -> tuple[str, str]:
    if match := _VPN.fullmatch(raw):
        return match[1], match[2]
    if match := _EVPN.fullmatch(raw):
        # The all-family parser also keeps the complete EVPN NLRI as key.
        return match[1], raw
    raise ValueError(f"Invalid VPN route: {raw}")


_ROUTE = re.compile(rf"BGP routing table entry for (\S+), version ({NUMBER})")
_PATHS = re.compile(
    rf"Paths: \(({NUMBER}) available, (?:"
    rf"best #({NUMBER}), (?:table (\S+)|no table)|(no best path))\)"
)


def _path_counts(match: re.Match[str], route: RouteEntry) -> None:
    if match[1].isdigit():
        route["paths_available"] = int(match[1])
    if match[4]:
        route["no_best_path"] = True
    elif match[2].isdigit():
        route["best_path"] = int(match[2])
    if match[3] and present(match[3]):
        route["table"] = match[3]
    elif match[0].endswith(", no table)"):
        route["no_table"] = True


def _summary(line: str, route: RouteEntry) -> None:
    if match := _PATHS.fullmatch(line):
        _path_counts(match, route)
    elif match := re.fullmatch(r"Flag: (\S+)", line):
        route["flag"] = match[1]
    elif match := re.fullmatch(r"Multipath: (.+)", line):
        route["multipath"] = match[1]
    elif line == "Additional-path":
        route["additional_path"] = True
    elif line == "Not advertised to any peer":
        route["not_advertised_to_any_peer"] = True
    else:
        raise ValueError(f"Invalid BGP route attribute: {line}")


def _update_groups(lines: list[str], index: int, route: RouteEntry) -> int:
    while index < len(lines) and re.fullmatch(r"[\d\s]+", lines[index]):
        if index + 1 < len(lines) and _next_hop(lines[index + 1]):
            break
        route.setdefault("advertised_to_update_groups", []).extend(
            map(int, lines[index].split())
        )
        index += 1
    return index


def _route(lines: list[str], index: int) -> tuple[str, RouteEntry, int]:
    match = _ROUTE.fullmatch(lines[index].strip())
    if not match:
        raise ValueError(f"Invalid BGP route: {lines[index]}")
    route: RouteEntry = {}
    if match[2].isdigit():
        route["version"] = int(match[2])
    index += 1
    seen: set[str] = set()
    while index < len(lines):
        line = lines[index].strip()
        if line.startswith(("Route Distinguisher:", "BGP routing table entry")):
            break
        if line.startswith("Refresh Epoch") or _SOURCE.fullmatch(line):
            path, index = _path(lines, index)
            route.setdefault("paths", []).append(path)
            continue
        heading = line.partition(":")[0]
        if heading in seen:
            raise ValueError(f"Duplicate BGP route attribute: {line}")
        seen.add(heading)
        index += 1
        if line == "Advertised to update-groups:":
            index = _update_groups(lines, index, route)
        else:
            _summary(line, route)
    if route.get("paths_available") == 0:
        route.setdefault("paths", [])
    return match[1], route, index


def _parse_routes(lines: list[str]) -> ShowBgpDetailResult:
    entries: dict[str, RdEntry] = {}
    current = None
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        if match := _RD_RE.fullmatch(line):
            current = match[1]
            if current in entries:
                raise ValueError(f"Duplicate route distinguisher: {line}")
            entry = entries[current] = RdEntry(rd=current, routes={})
            if match[2]:
                entry["default_vrf"] = match[2]
            index += 1
        else:
            raw, route, index = _route(lines, index)
            rd, prefix = _route_key(raw)
            if current and rd != current:
                raise ValueError(f"Inconsistent route distinguisher: {line}")
            routes = entries.setdefault(rd, RdEntry(rd=rd, routes={}))["routes"]
            if prefix in routes:
                raise ValueError(f"Duplicate BGP route: {line}")
            routes[prefix] = route
    if not any(entry["routes"] for entry in entries.values()):
        raise ValueError("No BGP route detail entries found")
    return {"route_distinguishers": entries}


@register(
    OS.CISCO_IOSXE,
    rf"show bgp vpnv4 unicast vrf (?P<vrf>{VRF}) "
    rf"(?P<prefix>{RD}:{IPV4_PREFIX})",
    doc_template="show bgp vpnv4 unicast vrf <vrf> <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show bgp vrf (?P<vrf>{VRF}) (?P<prefix>{IPV4_ADDRESS}(?:/\d\d?)?)",
    doc_template="show bgp vrf <vrf> <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip bgp vpnv4 vrf (?P<vrf>{VRF}) "
    rf"(?P<prefix>{IPV4_ADDRESS}(?:/\d\d?)?)",
    doc_template="show ip bgp vpnv4 vrf <vrf> <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp (?P<address_family>l2vpn evpn)(?: evi (?P<evi>\d+))?"
    r" route-type (?P<route_type>\d+)",
    doc_template="show ip bgp <address-family> [evi <evi>] route-type <route-type>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp l2vpn evpn route-type 1 (?P<esi>[\da-fA-F]{20}) (?P<eti>\d+)",
    doc_template="show ip bgp l2vpn evpn route-type 1 <esi> <eti>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp l2vpn evpn route-type 2 (?P<eti>\d+) (?P<mac>[\da-fA-F]{12})"
    r" (?P<ip>[\da-fA-F:.]+)",
    doc_template="show ip bgp l2vpn evpn route-type 2 <eti> <mac> <ip>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp l2vpn evpn route-type 3 (?P<eti>\d+) (?P<ip>[\da-fA-F:.]+)",
    doc_template="show ip bgp l2vpn evpn route-type 3 <eti> <ip>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp l2vpn evpn route-type 4 (?P<esi>[\da-fA-F]{20})"
    r" (?P<ip>[\da-fA-F:.]+)",
    doc_template="show ip bgp l2vpn evpn route-type 4 <esi> <ip>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp l2vpn evpn route-type 5 (?P<eti>\d+) (?P<ip>[\da-fA-F:.]+)"
    r" (?P<ip_len>\d+)",
    doc_template="show ip bgp l2vpn evpn route-type 5 <eti> <ip> <ip-len>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp (?P<address_family>l2vpn evpn)(?: evi (?P<evi>\d+))? detail",
    doc_template="show ip bgp <address-family> [evi <evi>] detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp (?P<address_family>[\w-]+(?: [\w-]+)?) all detail",
    doc_template="show ip bgp <address-family> all detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp (?P<address_family>[\w-]+(?: [\w-]+)?)"
    r" rd (?P<rd>[^\s|]+) (?P<route>(?!detail$)[^\s|]+)",
    doc_template="show ip bgp <address-family> rd <rd> <route>",
)
@register(
    OS.CISCO_IOSXE,
    r"show bgp (?P<address_family>[\w-]+(?: [\w-]+)?) rd (?P<rd>[^\s|]+) detail",
    doc_template="show bgp <address-family> rd <rd> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp (?P<address_family>[\w-]+(?: [\w-]+)?) rd (?P<rd>[^\s|]+) detail",
    doc_template="show ip bgp <address-family> rd <rd> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip bgp (?P<address_family>[\w-]+(?: [\w-]+)?) vrf (?P<vrf>[^\s|]+) detail",
    doc_template="show ip bgp <address-family> vrf <vrf> detail",
)
class ShowBgpDetailParser(
    BaseParser[ShowBgpDetailResult, "ShowBgpDetailResultWithNulls"]
):
    """Parse scoped VPN and EVPN routing table entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBgpDetailResult:
        """Read RD sections or infer the RD from each printed route."""
        lines = []
        for line in bgp_lines(output):
            if lines or line.strip().startswith(
                ("BGP routing table entry", "Route Distinguisher:")
            ):
                lines.append(line)
        return _parse_routes(lines)
