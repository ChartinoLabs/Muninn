"""Parse IOS-XE 'show vlan private-vlan' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_private_vlan import (
        ShowVlanPrivateVlanResultWithNulls,
    )

SecondaryVlanId = Annotated[str, SchemaDoc("Secondary VLAN ID.")]


class SecondaryVlan(TypedDict):
    """Secondary VLAN type and assigned ports."""

    type: NotRequired[str]
    ports: NotRequired[list[str]]


class ShowVlanPrivateVlanResult(TypedDict):
    """Parsed vlan private-vlan data."""

    primary_vlans: dict[VlanId, dict[SecondaryVlanId, SecondaryVlan]]


@register(OS.CISCO_IOSXE, "show vlan private-vlan")
class ShowVlanPrivateVlanParser(
    BaseParser[ShowVlanPrivateVlanResult, "ShowVlanPrivateVlanResultWithNulls"]
):
    """Parse 'show vlan private-vlan'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VLAN})

    @classmethod
    def parse(cls, output: str) -> ShowVlanPrivateVlanResult:
        """Extract vlan private-vlan data."""
        vlans: dict[str, dict[str, SecondaryVlan]] = {}
        for line in output.splitlines():
            parts = line.split(maxsplit=3)
            if not parts or not parts[0].isdecimal():
                continue
            if (
                len(parts) < 3
                or not parts[1].isdecimal()
                or "/" in parts[2]
                and INTERFACE_NAME_RE.fullmatch(parts[2].rstrip(","))
            ):
                msg = f"Invalid private VLAN row: {line}"
                raise ValueError(msg)
            secondary = vlans.setdefault(parts[0], {})
            if parts[1] in secondary:
                msg = f"Duplicate secondary VLAN: {line}"
                raise ValueError(msg)
            entry = SecondaryVlan()
            if not is_placeholder(parts[2]):
                entry["type"] = parts[2]
            if len(parts) == 4 and not is_placeholder(parts[3]):
                ports = [port.strip() for port in parts[3].split(",")]
                if not all(INTERFACE_NAME_RE.fullmatch(port) for port in ports):
                    msg = f"Invalid private VLAN ports: {line}"
                    raise ValueError(msg)
                entry["ports"] = [
                    canonical_interface_name(port, os=OS.CISCO_IOSXE) for port in ports
                ]
            secondary[parts[1]] = entry
        if not vlans:
            msg = "No private VLANs found"
            raise ValueError(msg)
        return {"primary_vlans": vlans}
