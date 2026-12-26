"""Parse IOS-XE internal CEF interface state and protocol subblocks."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.parsers.iosxe.show_cef_interface import (
    CefInterface,
    read_fast_flags,
    read_ip,
    read_policy,
    read_slot,
    read_switching,
)
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cef_interface_internal import (
        ShowCefInterfaceInternalResultWithNulls,
    )

Idb = Annotated[str, SchemaDoc("Interface descriptor block name.")]


class StatusFlags(TypedDict):
    """Status bit masks in the notation printed by the CLI."""

    status: str
    status2: str
    status3: str
    status4: str


class Verification(TypedDict, total=False):
    """Unicast reverse path verification parameters and drop counters."""

    via: str
    allow_default: bool
    acl: str
    drop: int
    sdrop: int
    allow_self_ping: bool
    table: str


class Subblock(TypedDict, total=False):
    """Protocol settings or the protocol discard count."""

    discarded_packets: int
    internet_address: str
    broadcast_address: str
    icmp_redirects: str
    icmp_unreachables: str
    optimized_neighbor_resolution: str
    ip_mtu: int
    ip_verify: Verification
    inbound_access_list: str
    outbound_access_list: str
    enabled: int
    unreachable: str
    redirect: str
    mtu: int
    flags: str
    switching_mode: str
    global_table: str
    input_features: list[str]
    unicast_rpf: Verification


class InternalInterface(CefInterface, total=False):
    """Interface status extended with internal flags and protocol state."""

    if_number_bracketed: int
    input_features: list[str]
    suppressed_input_features: list[str]
    ipv6_distributed_cef_switching: str
    flags: str
    hardware_flags: str
    ifindex_bracketed: int
    status_flags: dict[Idb, StatusFlags]
    subblocks: dict[AddressFamily, Subblock]


class Vrf(TypedDict):
    """VRF number and interfaces."""

    vrf_id: str
    interfaces: dict[InterfaceName, InternalInterface]


class ShowCefInterfaceInternalResult(TypedDict):
    """Internal CEF interfaces by VRF and interface name."""

    vrfs: dict[VrfName, Vrf]


def _verification(lines: Lines, prefix: str) -> Verification | None:
    row = lines.take(
        prefix + r"via=(\S+?)( \(allow default\))?,? acl=([^,]+), "
        rf"drop={NUMBER}, sdrop={NUMBER}(, allow self-ping)?(?:, table (\S+))?"
    )
    if not row:
        return None
    entry = Verification(via=row[1])
    if row[2]:
        entry["allow_default"] = True
    if has_value(row[3]):
        entry["acl"] = row[3]
    if row[4]:
        entry["drop"] = int(row[4])
    if row[5]:
        entry["sdrop"] = int(row[5])
    if row[6]:
        entry["allow_self_ping"] = True
    if row[7]:
        entry["table"] = row[7]
    return entry


def _ipv4(lines: Lines, address: str) -> Subblock:
    block = Subblock(internet_address=address)
    if value := lines.value(r"Broadcast address (\S+)"):
        block["broadcast_address"] = value
    if value := lines.value(r"ICMP redirects are (.+)"):
        block["icmp_redirects"] = value
    if value := lines.value(r"ICMP unreachables are (.+)"):
        block["icmp_unreachables"] = value
    if value := lines.value(r"Optimized neighbor resolution (.+)\."):
        block["optimized_neighbor_resolution"] = value
    if (mtu := lines.number(r"IP MTU (.+)")) is not None:
        block["ip_mtu"] = mtu
    if verify := _verification(lines, "ip verify: "):
        block["ip_verify"] = verify
    if value := lines.value(r"IPv4 ACL: Inbound access list is (.+)"):
        block["inbound_access_list"] = value
    if value := lines.value(r": Outbound access list is (.+)"):
        block["outbound_access_list"] = value
    return block


def _ipv6(lines: Lines) -> Subblock:
    row = lines.expect(
        rf"IPv6: enabled {NUMBER} unreachable (\S+) redirect (\S+)"
        rf" mtu {NUMBER} flags (\S+)"
    )
    block = Subblock(unreachable=row[2], redirect=row[3], flags=row[5])
    if row[1]:
        block["enabled"] = int(row[1])
    if row[4]:
        block["mtu"] = int(row[4])
    if value := lines.value(r"Switching mode is (.+)"):
        block["switching_mode"] = value
    if value := lines.value(r"Belongs to global table (.+)"):
        block["global_table"] = value
    if value := lines.value(r"Input features: (.+)"):
        block["input_features"] = value.split(", ")
    if value := lines.value(r"Inbound access list: (.+)"):
        block["inbound_access_list"] = value
    if value := lines.value(r"Optimized neighbor resolution (.+)\."):
        block["optimized_neighbor_resolution"] = value
    if verify := _verification(lines, "IPv6 unicast RPF: "):
        block["unicast_rpf"] = verify
    return block


def _subblocks(lines: Lines) -> dict[str, Subblock]:
    blocks: dict[str, Subblock] = {}
    while lines.rows:
        line = lines.next_line
        if row := lines.take(r"(IPv4): Internet address is (\S+)"):
            add(blocks, row[1], _ipv4(lines, row[2]), line)
        elif line.startswith("IPv6:"):
            add(blocks, "IPv6", _ipv6(lines), line)
        elif row := lines.take(
            rf"Protocol discard for (\S+) - discarded packets: {NUMBER}"
        ):
            block = Subblock()
            if row[2]:
                block["discarded_packets"] = int(row[2])
            add(blocks, row[1], block, line)
        else:
            break
    return blocks


def _interface(lines: Lines, status: str) -> InternalInterface:
    entry = InternalInterface(status=status)
    read_ip(lines, entry)
    if value := lines.value(r"Input features: (.+)"):
        entry["input_features"] = value.split(", ")
    if value := lines.value(r"Suppressed input features: (.+)"):
        entry["suppressed_input_features"] = value.split(", ")
    read_policy(lines, entry)
    if value := lines.value(r"IPv6 Distributed CEF switching (.+)"):
        entry["ipv6_distributed_cef_switching"] = value
    # Without a switching status the next line can be the CEF turbo vector.
    read_switching(lines, entry, status=r"(?!turbo vector$).+")
    if row := lines.take(r"Flags (\S+), hardware flags (\S+)"):
        entry["flags"], entry["hardware_flags"] = row.groups()
    read_fast_flags(lines, entry)
    if row := lines.take(rf"ifindex {NUMBER}\({NUMBER}\) \['{NUMBER}\]"):
        if row[1]:
            entry["ifindex"] = int(row[1])
        if row[2]:
            entry["ifindex_parenthetical"] = int(row[2])
        if row[3]:
            entry["ifindex_bracketed"] = int(row[3])
    read_slot(lines, entry)
    return entry


def _details(lines: Lines, entry: InternalInterface) -> None:
    if lines.take("Status flags:"):
        flags: dict[str, StatusFlags] = {}
        while row := lines.take(
            r"(\S+)\s+status (\S+) status2 (\S+) status3 (\S+) status4 (\S+)"
        ):
            add(
                flags,
                row[1],
                StatusFlags(
                    status=row[2], status2=row[3], status3=row[4], status4=row[5]
                ),
                row[0],
            )
        entry["status_flags"] = flags
    if lines.take("Subblocks:"):
        entry["subblocks"] = _subblocks(lines)


@register(
    OS.CISCO_IOSXE,
    rf"show cef interface (?P<interface>(?!.*\|){INTERFACE_ARGUMENT}) internal",
    doc_template="show cef interface <interface> internal",
)
class ShowCefInterfaceInternalParser(
    BaseParser[
        ShowCefInterfaceInternalResult, "ShowCefInterfaceInternalResultWithNulls"
    ]
):
    """Parse internal CEF details by VRF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCefInterfaceInternalResult:
        """Read interface parameters, descriptor flags, and protocol subblocks."""
        lines = Lines(output, rf"show cef interface {INTERFACE_ARGUMENT} internal")
        vrfs: dict[str, Vrf] = {}
        while lines.rows:
            row = lines.client(
                rf"({INTERFACE_NAME}) is (.+) \(if_number {NUMBER}\) \['{NUMBER}\]"
            )
            if row is None:
                raise ValueError(f"Invalid CEF interface: {lines.next_line}")
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            entry = _interface(lines, row[2])
            if row[3]:
                entry["if_number"] = int(row[3])
            if row[4]:
                entry["if_number_bracketed"] = int(row[4])
            vrf = lines.expect(r"VRF: (.+)\((\d+)\)")
            group = vrfs.setdefault(vrf[1], Vrf(vrf_id=vrf[2], interfaces={}))
            if group["vrf_id"] != vrf[2]:
                raise ValueError(f"Inconsistent VRF ID: {vrf[0]}")
            _details(lines, entry)
            add(group["interfaces"], name, entry, row[0])
        return {"vrfs": vrfs}
