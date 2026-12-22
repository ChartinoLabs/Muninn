"""Parser for 'show bgp vpnv4|vpnv6 unicast summary' commands on Cisco IOS-XR."""

from typing import TYPE_CHECKING

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_bgp_summary import (
    BgpSummaryMixin,
    ShowBgpSummaryResult,
)
from muninn.registry import register

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_vpnv4_unicast_summary import (
        ShowBgpSummaryResultWithNulls,
    )

__all__ = ["ShowBgpVpnv4UnicastSummaryParser", "ShowBgpVpnv6UnicastSummaryParser"]


@register(OS.CISCO_IOSXR, "show bgp vpnv4 unicast summary")
class ShowBgpVpnv4UnicastSummaryParser(
    BgpSummaryMixin, BaseParser["ShowBgpSummaryResult", "ShowBgpSummaryResultWithNulls"]
):
    """Parse 'show bgp vpnv4 unicast summary' on Cisco IOS-XR."""

    command_family = "VPNv4 Unicast"


@register(OS.CISCO_IOSXR, "show bgp vpnv6 unicast summary")
class ShowBgpVpnv6UnicastSummaryParser(
    BgpSummaryMixin, BaseParser["ShowBgpSummaryResult", "ShowBgpSummaryResultWithNulls"]
):
    """Parse 'show bgp vpnv6 unicast summary' on Cisco IOS-XR."""

    command_family = "VPNv6 Unicast"
