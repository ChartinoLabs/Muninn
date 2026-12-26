"""Parse IOS-XE uplink autoconfiguration state and scores by VLAN."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

from ._uac import ActiveEntry, active_table, status

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_uac_active_vlan import ShowUacActiveVlanResultWithNulls


class ShowUacActiveVlanResult(TypedDict):
    """Uplink autoconfiguration status and active VLANs."""

    uplink_autoconfig: str
    vlans: dict[VlanId, ActiveEntry]


@register(OS.CISCO_IOSXE, "show uac active-vlan")
class ShowUacActiveVlanParser(
    BaseParser[ShowUacActiveVlanResult, "ShowUacActiveVlanResultWithNulls"]
):
    """Parse uplink autoconfiguration state and scores by VLAN."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowUacActiveVlanResult:
        """Read both SVI and Initialized table layouts."""
        state, lines = status(output)
        entries = active_table(lines, ports=False)
        return ShowUacActiveVlanResult(uplink_autoconfig=state, vlans=entries)
