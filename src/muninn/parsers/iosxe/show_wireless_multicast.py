"""Parse 'show wireless multicast' on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import system_lines
from ._wireless_counters import wireless_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_multicast import (
        ShowWirelessMulticastResultWithNulls,
    )


class ShowWirelessMulticastResult(TypedDict):
    """Wireless multicast settings and CAPWAP group addresses."""

    multicast: NotRequired[str]
    ap_capwap_multicast: NotRequired[str]
    ap_capwap_ipv4_multicast_group_address: NotRequired[str]
    ap_capwap_ipv6_multicast_group_address: NotRequired[str]
    wireless_broadcast: NotRequired[str]
    wireless_multicast_non_ip_mcast: NotRequired[str]
    wireless_multicast_link_local: NotRequired[str]


_FIELDS = {
    "Multicast": "multicast",
    "AP Capwap Multicast": "ap_capwap_multicast",
    "AP Capwap IPv4 Multicast group Address": "ap_capwap_ipv4_multicast_group_address",
    "AP Capwap IPv6 Multicast group Address": "ap_capwap_ipv6_multicast_group_address",
    "Wireless Broadcast": "wireless_broadcast",
    "Wireless Multicast non-ip-mcast": "wireless_multicast_non_ip_mcast",
    "Wireless Multicast link-local": "wireless_multicast_link_local",
}


@register(OS.CISCO_IOSXE, "show wireless multicast")
class ShowWirelessMulticastParser(
    BaseParser[ShowWirelessMulticastResult, "ShowWirelessMulticastResultWithNulls"]
):
    """Read wireless multicast status and forwarding settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowWirelessMulticastResult:
        """Keep group addresses only when printed."""
        fields = wireless_fields(system_lines(output, cls.command), _FIELDS, set())
        if not fields:
            raise ValueError("Missing wireless multicast settings")
        return cast(ShowWirelessMulticastResult, fields)
