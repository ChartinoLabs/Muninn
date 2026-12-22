"""Parser for 'show ip dhcp snooping binding' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_snooping_binding import (
        ShowIpDhcpSnoopingBindingResultWithNulls,
    )

BindingKey = Annotated[
    str, SchemaDoc("Client MAC address and IP address separated by a slash.")
]
ClientMac = Annotated[str, SchemaDoc("Client's MAC address.")]


class DhcpSnoopingBindingEntry(TypedDict):
    """Schema for a DHCP snooping binding entry."""

    mac: str
    ip: str
    lease: int
    type: str


class DhcpSnoopingInterface(TypedDict):
    """Schema for DHCP snooping bindings on an interface."""

    vlan: NotRequired[dict[VlanId, DhcpSnoopingBindingEntry]]
    additional: NotRequired[dict[VlanId, dict[BindingKey, DhcpSnoopingBindingEntry]]]
    static: NotRequired[dict[VlanId, dict[ClientMac, str]]]


class ShowIpDhcpSnoopingBindingResult(TypedDict):
    """Schema for 'show ip dhcp snooping binding' parsed output."""

    total_bindings: int
    interfaces: NotRequired[dict[InterfaceName, DhcpSnoopingInterface]]


@register(OS.CISCO_IOSXE, "show ip source binding")
@register(OS.CISCO_IOSXE, "show ip dhcp snooping binding")
@register(OS.CISCO_IOS, "show ip dhcp snooping binding")
class ShowIpDhcpSnoopingBindingParser(
    BaseParser[
        ShowIpDhcpSnoopingBindingResult, "ShowIpDhcpSnoopingBindingResultWithNulls"
    ]
):
    """Parser for 'show ip dhcp snooping binding' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.DHCP,
            ParserTag.SWITCHING,
        }
    )

    _ENTRY_PATTERN = re.compile(
        r"^(?P<mac>\S+)\s+(?P<ip>\S+)\s+(?P<lease>\d+|infinite)\s+(?P<type>\S+)\s+"
        r"(?P<vlan>\d+)\s+(?P<interface>\S+)$"
    )
    _TOTAL_PATTERN = re.compile(
        r"^Total\s+number\s+of\s+bindings:\s+(?P<count>\d+)$", re.I
    )

    @staticmethod
    def _normalize_interface(interface: str) -> str:
        return canonical_interface_name(interface, os=OS.CISCO_IOSXE)

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpSnoopingBindingResult:
        """Parse 'show ip dhcp snooping binding' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed DHCP snooping bindings.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        result: ShowIpDhcpSnoopingBindingResult = {"total_bindings": 0}
        saw_total = False

        for line in output.splitlines():
            line = line.strip()
            total_match = cls._TOTAL_PATTERN.match(line)
            if total_match:
                saw_total = True
                result["total_bindings"] = int(total_match.group("count"))
                continue

            entry_match = cls._ENTRY_PATTERN.match(line)
            if entry_match:
                interfaces = result.setdefault("interfaces", {})
                interface = cls._normalize_interface(entry_match.group("interface"))
                vlan = entry_match.group("vlan")
                interface_entry = interfaces.setdefault(interface, {})
                mac = entry_match["mac"]
                ip = entry_match["ip"]
                if entry_match["type"] == "static":
                    interface_entry.setdefault("static", {}).setdefault(vlan, {})[
                        mac
                    ] = ip
                    continue
                entry: DhcpSnoopingBindingEntry = {
                    "mac": entry_match.group("mac"),
                    "ip": entry_match.group("ip"),
                    "lease": int(entry_match.group("lease")),
                    "type": entry_match.group("type"),
                }

                # Preserve the legacy first row and retain other clients on the VLAN.
                if vlan in interface_entry.setdefault("vlan", {}):
                    extra = interface_entry.setdefault("additional", {}).setdefault(
                        vlan, {}
                    )
                    extra[f"{mac}/{ip}"] = entry
                else:
                    interface_entry["vlan"][vlan] = entry

        if not saw_total:
            msg = "No total bindings line found"
            raise ValueError(msg)

        return result
