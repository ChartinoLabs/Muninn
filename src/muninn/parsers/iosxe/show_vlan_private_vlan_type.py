"""Parse IOS-XE 'show vlan private-vlan type' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

from ._switching import table_rows
from ._timing import add, present

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_private_vlan_type import (
        ShowVlanPrivateVlanTypeResultWithNulls,
    )


class PrivateVlan(TypedDict):
    """Type of one private VLAN."""

    type: NotRequired[str]


class ShowVlanPrivateVlanTypeResult(TypedDict):
    """Private VLANs by VLAN ID."""

    vlans: dict[VlanId, PrivateVlan]


@register(OS.CISCO_IOSXE, "show vlan private-vlan type")
class ShowVlanPrivateVlanTypeParser(
    BaseParser[ShowVlanPrivateVlanTypeResult, "ShowVlanPrivateVlanTypeResultWithNulls"]
):
    """Parse show vlan private-vlan type."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VLAN})

    @classmethod
    def parse(cls, output: str) -> ShowVlanPrivateVlanTypeResult:
        """Read the CLI output."""
        vlans: dict[str, PrivateVlan] = {}
        for row in table_rows(output, ("Vlan Type",), re.compile(r"(\d+)(?:\s+(.+))?")):
            entry = PrivateVlan()
            if row[2] and present(row[2]):
                entry["type"] = row[2]
            add(vlans, row[1], entry, row[0])
        if not vlans:
            raise ValueError("Missing private VLAN types")
        return {"vlans": vlans}
