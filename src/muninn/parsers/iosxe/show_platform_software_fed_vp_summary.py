"""Parse IOS-XE FED virtual port summaries."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_ifm import IfId, entry, table
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_vp_summary import (
        ShowPlatformSoftwareFedVpSummaryResultWithNulls,
    )


class VirtualPort(TypedDict, total=False):
    """Private VLAN and spanning tree properties."""

    pvlan_mode: str
    pvlan_vlan: int
    stp_state: str
    vtp_pruned: bool | str
    untagged: bool | str


class ShowPlatformSoftwareFedVpSummaryResult(TypedDict):
    """Virtual ports by interface ID and VLAN."""

    interfaces: dict[IfId, dict[VlanId, VirtualPort]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) vp summary interface "
    r"if_id (?P<interface_id>[^\s|]+)",
    doc_template=(
        "show platform software fed "
        "switch <switch> vp summary interface if_id <interface-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) vp summary interface if_id "
    r"(?P<interface_id>[^\s|]+)",
    doc_template=(
        "show platform software fed <mode> vp summary interface if_id <interface-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) vp summary vlan "
    r"(?P<vlan>\d+)",
    doc_template="show platform software fed switch <switch> vp summary vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) vp summary vlan "
    r"(?P<vlan>\d+)",
    doc_template="show platform software fed <mode> vp summary vlan <vlan>",
)
class ShowPlatformSoftwareFedVpSummaryParser(
    BaseParser[
        ShowPlatformSoftwareFedVpSummaryResult,
        "ShowPlatformSoftwareFedVpSummaryResultWithNulls",
    ]
):
    """Read FED virtual port summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedVpSummaryResult:
        """Parse virtual port summaries."""
        _, rows = table(
            output,
            "if_id vlan_id pvlan_mode pvlan_vlan stp_state vtp pruned Untagged",
        )
        interfaces: dict[str, dict[str, VirtualPort]] = {}
        keys = "pvlan_mode pvlan_vlan stp_state vtp_pruned untagged"
        for line, values in rows:
            if_id, vlan = values[:2]
            if not if_id.isdecimal() or not vlan.isdecimal():
                raise ValueError(f"Invalid virtual port: {line}")
            port = entry(VirtualPort, keys, values[2:], line)
            add(interfaces.setdefault(if_id, {}), vlan, port, line)
        return {"interfaces": interfaces}
