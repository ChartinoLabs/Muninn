"""Parse IOS-XE show port-security address output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, system_totals
from muninn.patterns import (
    INTERFACE_NAME,
    MAC_ADDRESS,
    SEPARATOR_DASH,
    SEPARATOR_DASH_SPACE,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_port_security_address import (
        ShowPortSecurityAddressResultWithNulls,
    )


MacAddress = Annotated[str, SchemaDoc("Secure MAC address.")]


class SecureAddress(TypedDict):
    """Address type, port, and optional flags printed in the table."""

    type: str
    port: str
    vlan_marked: NotRequired[bool]
    remaining_age_minutes: NotRequired[int]
    age_flag: NotRequired[str]


class ShowPortSecurityAddressResult(TypedDict):
    """Secure addresses by VLAN. System counts exclude one MAC per port."""

    vlans: dict[VlanId, dict[MacAddress, SecureAddress]]
    total_addresses_in_system: int
    max_addresses_limit_in_system: int


_ROW = (
    rf"(\*?)(\d+)\s+({MAC_ADDRESS})\s+(.+?)\s+({INTERFACE_NAME}|V)"
    r"(?:\s+(?:-|(\d+)(?:\s+\(([^)]+)\))?))?"
)


@register(OS.CISCO_IOSXE, "show port-security address")
class ShowPortSecurityAddressParser(
    BaseParser[ShowPortSecurityAddressResult, "ShowPortSecurityAddressResultWithNulls"]
):
    """Parse show port-security address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPortSecurityAddressResult:
        """Read the CLI output."""
        lines = Lines(output)
        lines.expect("Secure Mac Address Table")
        lines.expect(SEPARATOR_DASH)
        lines.expect(r"Vlan\s+Mac Address\s+Type\s+Ports\s+Remaining Age")
        lines.expect(r"\(mins\)")
        lines.expect(SEPARATOR_DASH_SPACE)
        vlans: dict[str, dict[str, SecureAddress]] = {}
        while not lines.take(SEPARATOR_DASH):
            row = lines.expect(_ROW)
            mark, vlan, mac, kind, port, age, flag = row.groups()
            addresses = vlans.setdefault(vlan, {})
            if mac in addresses:
                raise ValueError(f"Duplicate secure address: {row[0]}")
            entry = SecureAddress(
                type=kind,
                port=port
                if port == "V"
                else canonical_interface_name(port, os=OS.CISCO_IOSXE),
            )
            if mark:
                entry["vlan_marked"] = True
            if age:
                entry["remaining_age_minutes"] = int(age)
            if flag:
                entry["age_flag"] = flag
            addresses[mac] = entry
        total, limit = system_totals(lines)
        return ShowPortSecurityAddressResult(
            vlans=vlans,
            total_addresses_in_system=total,
            max_addresses_limit_in_system=limit,
        )
