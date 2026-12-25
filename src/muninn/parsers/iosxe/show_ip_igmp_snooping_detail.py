"""Parse IOS-XE show ip igmp snooping detail and VLAN settings."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._igmp_snooping import FieldMap, sections, settings
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping_detail import (
        ShowIpIgmpSnoopingDetailResultWithNulls,
    )


class Settings(TypedDict, total=False):
    """Global or per-VLAN snooping settings."""

    igmp_snooping: str
    pim_snooping: str
    multicast_router_learning_mode: str
    cgmp_interoperability_mode: str
    topology_change: str
    igmpv3_snooping: str
    igmpv2_immediate_leave: str
    explicit_host_tracking: str
    report_suppression: str
    tcn_solicit_query: str
    tcn_flood_query_count: int
    robustness_variable: int
    last_member_query_count: int
    last_member_query_interval: int


class ShowIpIgmpSnoopingDetailResult(TypedDict):
    """Snooping configuration by scope."""

    global_settings: NotRequired[Settings]
    vlans: NotRequired[dict[VlanId, Settings]]


_LABELS: FieldMap = {
    "IGMP snooping": ("igmp_snooping", str),
    "Global PIM Snooping": ("pim_snooping", str),
    "Pim Snooping": ("pim_snooping", str),
    "IGMPv3 snooping": ("igmpv3_snooping", str),
    "IGMPv2 immediate leave": ("igmpv2_immediate_leave", str),
    "Explicit host tracking": ("explicit_host_tracking", str),
    "Multicast router learning mode": ("multicast_router_learning_mode", str),
    "CGMP interoperability mode": ("cgmp_interoperability_mode", str),
    "Report suppression": ("report_suppression", str),
    "TCN solicit query": ("tcn_solicit_query", str),
    "TCN flood query count": ("tcn_flood_query_count", int),
    "Robustness variable": ("robustness_variable", int),
    "Last member query count": ("last_member_query_count", int),
    "Last member query interval": ("last_member_query_interval", int),
    "Topology change": ("topology_change", str),
}


def _settings(lines: list[str]) -> Settings:
    return cast(Settings, settings(lines, _LABELS))


@register(
    OS.CISCO_IOSXE,
    r"show ip igmp snooping vlan (?P<vlan>\d+)",
    doc_template="show ip igmp snooping vlan <vlan>",
)
@register(OS.CISCO_IOSXE, "show ip igmp snooping detail")
class ShowIpIgmpSnoopingDetailParser(
    BaseParser[
        ShowIpIgmpSnoopingDetailResult, "ShowIpIgmpSnoopingDetailResultWithNulls"
    ]
):
    """Parse show ip igmp snooping detail and VLAN settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingDetailResult:
        """Extract show ip igmp snooping data."""
        intro, global_lines, vlan_lines = sections(
            command_body(output, r"show ip igmp snooping (?:detail|vlan \d+)"),
            global_heading="Global IGMP Snooping configuration:",
            vlan_heading=r"Vlan (\d+):",
        )
        global_settings = _settings(intro + global_lines)
        vlans = {vlan: _settings(lines) for vlan, lines in vlan_lines.items()}
        if not global_settings and not any(vlans.values()):
            raise ValueError("No snooping settings found")
        result = ShowIpIgmpSnoopingDetailResult()
        if global_settings:
            result["global_settings"] = global_settings
        if vlans:
            result["vlans"] = vlans
        return result
