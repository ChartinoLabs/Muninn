"""Parse IOS-XE OSPF MPLS LDP interface state."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import TimedHeader, timed_header
from muninn.parsers.iosxe._routing import add, interface, present
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, OspfProcessId, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_ospf_mpls_ldp_interface import (
        ShowIpOspfMplsLdpInterfaceResultWithNulls,
    )


class LdpInterface(TypedDict, total=False):
    """Area and LDP synchronization settings on one interface."""

    area: str
    ldp: str
    ldp_igp_synchronization: str
    holddown_timer: str
    state: str


class Process(TypedDict):
    """OSPF process interfaces."""

    interfaces: dict[InterfaceName, LdpInterface]


class Vrf(TypedDict):
    """OSPF processes in a named VRF."""

    processes: dict[OspfProcessId, Process]


class ShowIpOspfMplsLdpInterfaceResult(TimedHeader):
    """Global OSPF processes and processes grouped by printed VRF."""

    processes: NotRequired[dict[OspfProcessId, Process]]
    vrfs: NotRequired[dict[VrfName, Vrf]]


def _details(lines: Lines, area: str | None) -> LdpInterface:
    entry = LdpInterface()
    if area and present(area):
        entry["area"] = area
    if ldp := lines.value("LDP is (.+)"):
        entry["ldp"] = ldp
    if sync := lines.value(r"LDP-IGP Synchronization\s*:\s*(.*)"):
        entry["ldp_igp_synchronization"] = sync
    if hold := lines.value("Holddown timer is (.+)"):
        entry["holddown_timer"] = hold
    if state := lines.value("Interface is (.+)"):
        entry["state"] = state
    return entry


@register(OS.CISCO_IOSXE, "show ip ospf mpls ldp interface")
class ShowIpOspfMplsLdpInterfaceParser(
    BaseParser[
        ShowIpOspfMplsLdpInterfaceResult, "ShowIpOspfMplsLdpInterfaceResultWithNulls"
    ]
):
    """Read OSPF LDP status for the reported interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfMplsLdpInterfaceResult:
        """Group each interface under its own process and optional VRF."""
        lines = Lines(output, r"sh(?:ow)? ip ospf mpls ldp interface")
        result = ShowIpOspfMplsLdpInterfaceResult(**timed_header(lines))
        if not lines.rows:
            raise ValueError("Missing OSPF LDP interfaces")
        while lines.rows:
            name = lines.expect(rf"{INTERFACE_NAME}|OSPF_SL\d+")[0]
            if prefix := lines.take(r"Process ID \S+, VRF \S+,"):
                lines.rows.appendleft(f"{prefix[0]} {lines.expect(r'Area(?: .+)?')[0]}")
            row = lines.expect(r"Process ID (\S+?),(?: VRF (\S+?),)? Area(?: (.+))?")
            if row[2] and present(row[2]):
                vrfs = result.setdefault("vrfs", {})
                processes = vrfs.setdefault(row[2], Vrf(processes={}))["processes"]
            else:
                processes = result.setdefault("processes", {})
            process = processes.setdefault(row[1], Process(interfaces={}))
            add(process["interfaces"], interface(name), _details(lines, row[3]), name)
        return result
