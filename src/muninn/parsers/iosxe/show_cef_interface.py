"""Parse IOS-XE interface CEF status."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import NUMBER, PLACEHOLDER
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cef_interface import ShowCefInterfaceResultWithNulls


class CefInterface(TypedDict):
    """Interface and hardware forwarding parameters."""

    status: str
    if_number: NotRequired[int]
    hwidb_fast_if_number: NotRequired[int]
    hwidb_firstsw_if_number: NotRequired[int]
    internet_address: NotRequired[str]
    internet_protocol_processing: NotRequired[str]
    icmp_redirects: NotRequired[str]
    ip_unicast_rpf_check: NotRequired[str]
    ip_policy_routing: NotRequired[str]
    bgp_policy_accounting_input: NotRequired[str]
    bgp_policy_accounting_output: NotRequired[str]
    hardware_idb: NotRequired[str]
    fast_switching_type: NotRequired[int]
    interface_type: NotRequired[int]
    ip_cef_switching: NotRequired[str]
    ip_turbo_vectors: NotRequired[list[str]]
    vpn_forwarding_table: NotRequired[str]
    ip_prefix_lookup: NotRequired[str]
    input_fast_flags: NotRequired[str]
    output_fast_flags: NotRequired[str]
    ifindex: NotRequired[int]
    ifindex_parenthetical: NotRequired[int]
    slot: NotRequired[int]
    slot_parenthetical: NotRequired[int]
    slot_unit: NotRequired[int]
    vc: NotRequired[int]
    ip_mtu: NotRequired[int]


class ShowCefInterfaceResult(TypedDict):
    """CEF status by interface."""

    interfaces: dict[InterfaceName, CefInterface]


def _ip(lines: Lines, entry: CefInterface) -> None:
    if (number := lines.number(r"Corresponding hwidb fast_if_number (.+)")) is not None:
        entry["hwidb_fast_if_number"] = number
    if (
        number := lines.number(r"Corresponding hwidb firstsw->if_number (.+)")
    ) is not None:
        entry["hwidb_firstsw_if_number"] = number
    if value := lines.value(r"Internet address is (\S+)"):
        entry["internet_address"] = value
    if value := lines.value(r"Internet Protocol processing (.+)"):
        entry["internet_protocol_processing"] = value
    if value := lines.value(r"ICMP redirects are (.+)"):
        entry["icmp_redirects"] = value
    if value := lines.value(r"IP unicast RPF check is (.+)"):
        entry["ip_unicast_rpf_check"] = value
    if value := lines.value(r"IP policy routing is (.+)"):
        entry["ip_policy_routing"] = value
    if value := lines.value(r"BGP based policy accounting on input is (.+)"):
        entry["bgp_policy_accounting_input"] = value
    if value := lines.value(r"BGP based policy accounting on output is (.+)"):
        entry["bgp_policy_accounting_output"] = value


def _switching(lines: Lines, entry: CefInterface) -> None:
    if value := lines.value(rf"Hardware idb is ({INTERFACE_NAME})"):
        entry["hardware_idb"] = canonical_interface_name(value, os=OS.CISCO_IOSXE)
    if row := lines.take(r"Fast switching type (\d+), interface type (\d+)"):
        entry["fast_switching_type"] = int(row[1])
        entry["interface_type"] = int(row[2])
    if value := lines.value(r"IP CEF switching (.+)"):
        entry["ip_cef_switching"] = value
    while vector := lines.take(r"IP (.+) turbo vector"):
        entry.setdefault("ip_turbo_vectors", []).append(vector[1])
    if value := lines.value(r'VPN Forwarding table "([^"]+)"'):
        entry["vpn_forwarding_table"] = value
    if value := lines.value(r"IP prefix lookup (.+)"):
        entry["ip_prefix_lookup"] = value
    if flags := lines.take(r"Input fast flags (\S+), Output fast flags (\S+)"):
        entry["input_fast_flags"], entry["output_fast_flags"] = flags.groups()


def _location(lines: Lines, entry: CefInterface) -> None:
    if row := lines.take(r"ifindex (\d+)\((\d+)\)"):
        entry["ifindex"], entry["ifindex_parenthetical"] = map(int, row.groups())
    if row := lines.take(
        rf"Slot (\d+) \((\d+)\) Slot unit (\d+) VC (?:(-?\d+)|{PLACEHOLDER})"
    ):
        entry["slot"], entry["slot_parenthetical"], entry["slot_unit"] = map(
            int, row.groups()[:3]
        )
        if row[4]:
            entry["vc"] = int(row[4])
    if (mtu := lines.number(r"IP MTU (.+)")) is not None:
        entry["ip_mtu"] = mtu


@register(
    OS.CISCO_IOSXE,
    rf"show cef interface (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show cef interface <interface>",
)
class ShowCefInterfaceParser(
    BaseParser[ShowCefInterfaceResult, "ShowCefInterfaceResultWithNulls"]
):
    """Parse IOS-XE interface CEF status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCefInterfaceResult:
        """Read forwarding parameters, including interfaces without IP processing."""
        body = command_body(output, rf"show cef interface {INTERFACE_ARGUMENT}")
        lines = Lines(re.sub(rf"(?m)^({INTERFACE_NAME})\s*\n\s*(?=is )", r"\1 ", body))
        interfaces: dict[str, CefInterface] = {}
        while lines.rows:
            header = lines.expect(rf"({INTERFACE_NAME}) is (.+) \(if_number {NUMBER}\)")
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            if name in interfaces:
                raise ValueError(f"Duplicate CEF interface: {header[0]}")
            entry: CefInterface = {"status": header[2]}
            if header[3]:
                entry["if_number"] = int(header[3])
            _ip(lines, entry)
            _switching(lines, entry)
            _location(lines, entry)
            interfaces[name] = entry
        if not interfaces:
            raise ValueError("Missing interface")
        return {"interfaces": interfaces}
