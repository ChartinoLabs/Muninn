"""Parse IOS-XE show hsr ring allowed-vlan."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._hsr_ring import RingName, rings
from ._lag import present

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hsr_ring_allowed_vlan import (
        ShowHsrRingAllowedVlanResultWithNulls,
    )


class RingVlans(TypedDict):
    """Allowed VLANs in printed order."""

    allowed_vlans: list[str]


class ShowHsrRingAllowedVlanResult(TypedDict):
    """VLAN membership by HSR ring."""

    rings: dict[RingName, RingVlans]


def _vlans(lines: list[str]) -> RingVlans:
    if (
        lines[0] != "Vlan allowed list"
        or len(lines) < 2
        or any(not line.endswith(",") for line in lines[1:-1])
    ):
        raise ValueError(f"Invalid HSR VLAN list: {lines}")
    text = "".join(lines[1:])
    vlans = [value.strip() for value in text.split(",")] if present(text) else []
    if not all(vlan.isdecimal() for vlan in vlans):
        raise ValueError(f"Invalid HSR VLAN list: {lines}")
    return {"allowed_vlans": vlans}


@register(OS.CISCO_IOSXE, "show hsr ring allowed-vlan")
class ShowHsrRingAllowedVlanParser(
    BaseParser[ShowHsrRingAllowedVlanResult, "ShowHsrRingAllowedVlanResultWithNulls"]
):
    """Parse show hsr ring allowed-vlan."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.REDUNDANCY, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHsrRingAllowedVlanResult:
        """Read the allowed VLAN list for each ring."""
        return {"rings": rings(output, _vlans)}
