"""Parser for 'show bgp all evpn summary' command on Cisco IOS-XR."""

from typing import TYPE_CHECKING

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_bgp_summary import (
    BgpSummaryMixin,
    ShowBgpSummaryResult,
)
from muninn.registry import register

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_all_evpn_summary import (
        ShowBgpSummaryResultWithNulls,
    )

__all__ = ["ShowBgpAllEvpnSummaryParser"]


@register(OS.CISCO_IOSXR, "show bgp l2vpn evpn summary")
@register(OS.CISCO_IOSXR, "show bgp all evpn summary")
class ShowBgpAllEvpnSummaryParser(
    BgpSummaryMixin, BaseParser["ShowBgpSummaryResult", "ShowBgpSummaryResultWithNulls"]
):
    """Parse 'show bgp all evpn summary' on Cisco IOS-XR."""

    command_family = "L2VPN EVPN"
