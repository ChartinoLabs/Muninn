"""Parse IOS-XE 'show port-security interface <interface> address vlan' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

from ._columns import NUMBER
from ._security import Lines, table_fields
from ._timing import add, present

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_port_security_interface_address_vlan import (
        ShowPortSecurityInterfaceAddressVlanResultWithNulls,
    )


class VlanAddresses(TypedDict):
    """Address maximum and current count for a VLAN."""

    maximum: NotRequired[int | str]
    current: NotRequired[int]


class ShowPortSecurityInterfaceAddressVlanResult(TypedDict):
    """Effective default address limit and VLAN-specific usage."""

    default_maximum_in_use: NotRequired[int]
    vlans: dict[VlanId, VlanAddresses]


@register(
    OS.CISCO_IOSXE,
    r"show port-security interface "
    rf"(?P<interface>(?!.*\|){INTERFACE_ARGUMENT}) address vlan",
    doc_template="show port-security interface <interface> address vlan",
)
class ShowPortSecurityInterfaceAddressVlanParser(
    BaseParser[
        ShowPortSecurityInterfaceAddressVlanResult,
        "ShowPortSecurityInterfaceAddressVlanResultWithNulls",
    ]
):
    """Parse show port-security interface <interface> address vlan."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPortSecurityInterfaceAddressVlanResult:
        """Read the CLI output."""
        command = rf"show port-security interface {INTERFACE_ARGUMENT} address vlan"
        rows = Lines(output, command)
        limit = rows.take(rf"Default maximum: not set, using ({NUMBER})")
        header = rows.expect(r"VLAN\s+Maximum\s+Current")[0]
        vlans: dict[str, VlanAddresses] = {}
        for line in rows.rows:
            vlan, maximum, current = table_fields(line, header)
            if not vlan.isdecimal() or (present(current) and not current.isdecimal()):
                raise ValueError(f"Invalid VLAN address counts: {line}")
            entry = VlanAddresses()
            if present(maximum):
                entry["maximum"] = int(maximum) if maximum.isdecimal() else maximum
            if present(current):
                entry["current"] = int(current)
            add(vlans, vlan, entry, line)
        if not vlans:
            raise ValueError("Missing secure VLAN address counts")
        result = ShowPortSecurityInterfaceAddressVlanResult(vlans=vlans)
        if limit and present(limit[1]):
            result["default_maximum_in_use"] = int(limit[1])
        return result
