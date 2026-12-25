"""Parse IOS-XR show l2vpn xconnect mp2mp detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.parsers.cisco_iosxr._l2_lines import l2_lines, number
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_l2vpn_xconnect_detail import GroupName, XconnectName

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_xconnect_mp2mp_detail import (
        ResultWithNulls,
    )


Mp2mpName = Annotated[str, SchemaDoc("MP2MP service name.")]


class Parameters(TypedDict, total=False):
    """Local or remote pseudowire parameters."""

    label: int
    mtu: int
    control_word: str
    pw_type: str
    ce_id: int


class AttachmentCircuit(TypedDict):
    """Attachment circuit and VLAN ranges."""

    interface: str
    state: str
    type: NotRequired[str]
    num_ranges: NotRequired[int]
    vlan_ranges: NotRequired[list[list[int]]]
    mtu: NotRequired[int]
    xc_id: NotRequired[str]
    interworking: NotRequired[str]


class Pseudowire(TypedDict):
    """Discovered pseudowire and signaled parameters."""

    neighbor: str
    pw_id: NotRequired[int]
    state: str
    state_detail: NotRequired[str]
    pw_class: NotRequired[str]
    xc_id: NotRequired[str]
    encapsulation: NotRequired[str]
    auto_discovered: NotRequired[str]
    protocol: NotRequired[str]
    local: NotRequired[Parameters]
    remote: NotRequired[Parameters]


class Xconnect(TypedDict):
    """A point-to-point cross-connect within the MP2MP service."""

    state: str
    interworking: NotRequired[str]
    local_ce_id: NotRequired[int]
    remote_ce_id: NotRequired[int]
    discovery_state: NotRequired[str]
    segment_1: NotRequired[AttachmentCircuit]
    segment_2: NotRequired[Pseudowire]


class Service(TypedDict):
    """MP2MP VPN and discovery settings."""

    state: str
    vpn_id: NotRequired[int]
    vpn_mtu: NotRequired[int]
    l2_encapsulation: NotRequired[str]
    auto_discovery: NotRequired[str]
    discovery_state: NotRequired[str]
    state_detail: NotRequired[str]
    route_distinguisher: NotRequired[str]
    rd_mode: NotRequired[str]
    import_route_targets: NotRequired[list[str]]
    export_route_targets: NotRequired[list[str]]
    signaling_protocol: NotRequired[str]
    ce_range: NotRequired[int]
    xconnects: NotRequired[dict[XconnectName, Xconnect]]


class Result(TypedDict):
    """MP2MP services by group and name."""

    groups: dict[GroupName, dict[Mp2mpName, Service]]


def _targets(lines: Lines) -> list[str]:
    targets: list[str] = []
    while target := lines.take(r"[\d.]+:\d+"):
        if target[0] in targets:
            raise ValueError(target[0])
        targets.append(target[0])
    return targets


def _discovery(lines: Lines, service: Service) -> None:
    if auto := lines.take(r"Auto Discovery: (.+), state is (.+?)(?: \((.+)\))?"):
        service["auto_discovery"] = auto[1]
        service["discovery_state"] = auto[2]
        if auto[3]:
            service["state_detail"] = auto[3]
    if rd := lines.take(r"Route Distinguisher: \((.+)\) (\S+)"):
        service["rd_mode"] = rd[1]
        service["route_distinguisher"] = rd[2]
    if lines.take("Import Route Targets:"):
        service["import_route_targets"] = _targets(lines)
    if lines.take("Export Route Targets:"):
        service["export_route_targets"] = _targets(lines)
    if protocol := lines.take(r"Signaling protocol:\s*(.+)"):
        service["signaling_protocol"] = protocol[1]
    if ce := lines.take(r"CE Range:\s*(\S+)"):
        if not placeholder(ce[1]):
            service["ce_range"] = number(ce[1], ce[0])


def _ac(lines: Lines, header: re.Match[str]) -> AttachmentCircuit:
    ac = AttachmentCircuit(
        interface=canonical_interface_name(header[1], os=OS.CISCO_IOSXR),
        state=header[2],
    )
    if kind := lines.take(r"Type (.+); Num Ranges: (\S+)"):
        ac["type"] = kind[1]
        if not placeholder(kind[2]):
            ac["num_ranges"] = number(kind[2], kind[0])
    if ranges := lines.take(r"VLAN ranges: ((?:\[\d+,\s*\d+\]\s*)+)"):
        ac["vlan_ranges"] = [
            [int(a), int(b)] for a, b in re.findall(r"\[(\d+),\s*(\d+)\]", ranges[1])
        ]
    if mtu := lines.take(r"MTU (\S+); XC ID (\S+); interworking (.+)"):
        if not placeholder(mtu[1]):
            ac["mtu"] = number(mtu[1], mtu[0])
        if not placeholder(mtu[2]):
            ac["xc_id"] = mtu[2]
        if not placeholder(mtu[3]):
            ac["interworking"] = mtu[3]
    return ac


def _parameters(lines: Lines, pw: Pseudowire) -> None:
    rule = lines.require(r"-+\s+-+\s+(-+)")
    remote_start = rule.start(1)
    local = Parameters()
    remote = Parameters()
    for label, key in (
        ("Label", "label"),
        ("MTU", "mtu"),
        ("Control word", "control_word"),
        ("PW type", "pw_type"),
        ("CE-ID", "ce_id"),
    ):
        row = lines.take(rf"{label}\s+(.+)")
        if not row:
            continue
        # When one cell is blank, its position distinguishes local from remote.
        values = re.split(r"\s{2,}", row[1], maxsplit=1)
        if len(values) == 1:
            values.insert(0 if row.start(1) >= remote_start else 1, "")
        for side, value in zip((local, remote), values, strict=True):
            if not value or placeholder(value):
                continue
            if key in ("control_word", "pw_type"):
                side[key] = value
            elif value.isdigit():
                side[key] = int(value)
            else:
                raise ValueError(row[0])
    if local:
        pw["local"] = local
    if remote:
        pw["remote"] = remote


def _pw(lines: Lines, header: re.Match[str]) -> Pseudowire:
    pw = Pseudowire(neighbor=header[1], state=header[3])
    if not placeholder(header[2]):
        pw["pw_id"] = number(header[2], header[0])
    if header[4]:
        pw["state_detail"] = header[4].strip()
    if info := lines.take(r"PW class (.+), XC ID (\S+)"):
        if not placeholder(info[1]):
            pw["pw_class"] = info[1]
        if not placeholder(info[2]):
            pw["xc_id"] = info[2]
    if encap := lines.take(
        r"Encapsulation (.+), Auto-discovered \((.+)\), protocol (.+)"
    ):
        pw["encapsulation"] = encap[1]
        pw["auto_discovered"] = encap[2]
        pw["protocol"] = encap[3]
    if lines.take(r"MPLS\s+Local\s+Remote"):
        _parameters(lines, pw)
    return pw


def _xconnect(lines: Lines, header: re.Match[str]) -> Xconnect:
    xc = Xconnect(state=header[3])
    if not placeholder(header[4]):
        xc["interworking"] = header[4]
    if ce := lines.take(
        r"Local CE ID: (\S+), Remote CE ID: (\S+), Discovery State: (.+)"
    ):
        if not placeholder(ce[1]):
            xc["local_ce_id"] = number(ce[1], ce[0])
        if not placeholder(ce[2]):
            xc["remote_ce_id"] = number(ce[2], ce[0])
        xc["discovery_state"] = ce[3]
    if ac := lines.take(rf"AC: ({INTERFACE_NAME}), state is (.+)"):
        xc["segment_1"] = _ac(lines, ac)
    if pw := lines.take(
        r"PW: neighbor (\S+), PW ID (\S+), state is (.+?)(?: \((.+)\))?"
    ):
        xc["segment_2"] = _pw(lines, pw)
    return xc


def _service(lines: Lines, group: str, state: str) -> Service:
    service = Service(state=state)
    if vpn := lines.take(r"VPN ID: (\S+)"):
        if not placeholder(vpn[1]):
            service["vpn_id"] = number(vpn[1], vpn[0])
    if mtu := lines.take(r"VPN MTU: (\S+)"):
        if not placeholder(mtu[1]):
            service["vpn_mtu"] = number(mtu[1], mtu[0])
    if encap := lines.take(r"L2 Encapsulation: (.+)"):
        service["l2_encapsulation"] = encap[1]
    _discovery(lines, service)
    while xc := lines.take(r"Group (\S+), XC (\S+), state is (.+); Interworking (.+)"):
        if xc[1] != group:
            raise ValueError(xc[0])
        entries = service.setdefault("xconnects", {})
        check_new(entries, xc[2], xc[0])
        entries[xc[2]] = _xconnect(lines, xc)
    return service


@register(OS.CISCO_IOSXR, "show l2vpn xconnect mp2mp detail")
class ShowL2vpnXconnectMp2mpDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse IOS-XR show l2vpn xconnect mp2mp detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Keep each cross-connect under its MP2MP service."""
        lines = l2_lines(output)
        result = Result(groups={})
        while lines.line:
            header = lines.require(r"Group (\S+), MP2MP (\S+), state: (.+)")
            services = result["groups"].setdefault(header[1], {})
            check_new(services, header[2], header[0])
            services[header[2]] = _service(lines, header[1], header[3])
        if not result["groups"]:
            raise ValueError("Missing MP2MP service")
        return result
