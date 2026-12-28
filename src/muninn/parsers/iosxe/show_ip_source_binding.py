"""Parser for IP source and DHCP snooping bindings on IOS and IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ip_binding import ENTRY_PATTERN, TOTAL_PATTERN
from muninn.patterns import INTERFACE_ARGUMENT, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_source_binding import (
        ShowIpSourceBindingResultWithNulls,
    )

ClientMac = Annotated[str, SchemaDoc("Client's MAC address.")]
ClientIp = Annotated[str, SchemaDoc("Client's IP address.")]


class SourceBindingEntry(TypedDict):
    """An IP source binding with its lease in seconds or an infinite lease."""

    type: str
    lease: int | Literal["infinite"]


class SourceBindingInterface(TypedDict):
    """IP source bindings on an interface."""

    vlans: dict[VlanId, dict[ClientMac, dict[ClientIp, SourceBindingEntry]]]


class ShowIpSourceBindingResult(TypedDict):
    """Parsed IP source or DHCP snooping bindings."""

    total_bindings: int
    interfaces: NotRequired[dict[InterfaceName, SourceBindingInterface]]


@register(
    OS.CISCO_IOS,
    rf"show ip dhcp snooping binding (?P<mac>{MAC_ADDRESS})",
    doc_template="show ip dhcp snooping binding <mac>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip dhcp snooping binding (?P<mac>{MAC_ADDRESS})",
    doc_template="show ip dhcp snooping binding <mac>",
)
@register(OS.CISCO_IOS, r"show ip source binding vlan (?P<vlan>\d+)")
@register(
    OS.CISCO_IOS,
    rf"show ip source binding interface (?P<interface>{INTERFACE_ARGUMENT})",
)
@register(OS.CISCO_IOSXE, r"show ip source binding vlan (?P<vlan>\d+)")
@register(
    OS.CISCO_IOSXE,
    rf"show ip source binding interface (?P<interface>{INTERFACE_ARGUMENT})",
)
@register(
    OS.CISCO_IOS,
    rf"show ip dhcp snooping binding interface (?P<interface>{INTERFACE_ARGUMENT})",
)
@register(OS.CISCO_IOS, r"show ip dhcp snooping binding vlan (?P<vlan>\d+)")
@register(
    OS.CISCO_IOSXE,
    rf"show ip dhcp snooping binding interface (?P<interface>{INTERFACE_ARGUMENT})",
)
@register(OS.CISCO_IOSXE, r"show ip dhcp snooping binding vlan (?P<vlan>\d+)")
@register(OS.CISCO_IOS, "show ip dhcp snooping binding")
@register(OS.CISCO_IOSXE, "show ip dhcp snooping binding")
@register(OS.CISCO_IOSXE, "show ip source binding")
@register(OS.CISCO_IOS, "show ip source binding")
class ShowIpSourceBindingParser(
    BaseParser[ShowIpSourceBindingResult, "ShowIpSourceBindingResultWithNulls"]
):
    """Parse static and DHCP snooping source bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpSourceBindingResult:
        """Group source bindings by interface, VLAN, MAC and IP."""
        interfaces: dict[InterfaceName, SourceBindingInterface] = {}
        total = None
        for line in output.splitlines():
            line = line.strip()
            if count := TOTAL_PATTERN.match(line):
                total = int(count["count"])
                continue
            if not (row := ENTRY_PATTERN.match(line)):
                continue

            interface = canonical_interface_name(row["interface"], os=OS.CISCO_IOSXE)
            vlan, mac, ip = row["vlan"], row["mac"], row["ip"]
            vlans = interfaces.setdefault(interface, {"vlans": {}})["vlans"]
            bindings = vlans.setdefault(vlan, {}).setdefault(mac, {})
            if ip in bindings:
                msg = f"Duplicate source binding on {interface} VLAN {vlan} {mac} {ip}"
                raise ValueError(msg)

            lease = row["lease"]
            bindings[ip] = {
                "type": row["type"],
                "lease": "infinite" if lease == "infinite" else int(lease),
            }

        if total is None:
            msg = "No total bindings line found"
            raise ValueError(msg)
        result: ShowIpSourceBindingResult = {"total_bindings": total}
        if interfaces:
            result["interfaces"] = interfaces
        return result
