"""Parse IOS-XE FED EtherChannel load-balancing decisions."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._dhcp import IPV6
from ._fed_l2 import MODE, MODE_DOC, SWITCH, SWITCH_DOC
from ._fed_punt import report
from ._timing import interface

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_etherchannel_load_balance import (  # noqa: E501
        ShowPlatformSoftwareFedEtherchannelLoadBalanceResultWithNulls,
    )


class ShowPlatformSoftwareFedEtherchannelLoadBalanceResult(TypedDict):
    """Selected EtherChannel member."""

    dest_port: str


_CHANNEL = r"etherchannel (?P<port_channel>\d+) load-balance "
_DOC = "etherchannel <port-channel> load-balance "
_MAC = r" (?P<src_mac>[^\s|]+)"
# A truncated two-MAC command must not match the one-MAC form with a MAC as its IP.
_SINGLE_MAC = _MAC + rf"(?! {MAC_ADDRESS} )"
_VLAN = r" (?P<vlan>\d+)"
_IP = r" (?P<source>[^\s|]+) (?P<destination>[^\s|]+)"
_V4 = _IP + r" (?P<protocol>[^\s|]+)"
_V6 = _IP + r" (?P<flow_label>[^\s|]+) (?P<next_header>[^\s|]+)"
_PORTS = r" (?P<src_port>[^\s|]+) (?P<dst_port>[^\s|]+)"
_V4_DOC = " <source> <destination> <protocol>"
_V6_DOC = " <source> <destination> <flow-label> <next-header>"
_PORTS_DOC = " <src-port> <dst-port>"


_PAIR_CHANNEL = (
    r"show platform software fed switch (?P<switch>active|standby|\d+) " + _CHANNEL
)
_PAIR_DOC = SWITCH_DOC + _DOC
_MACS = rf" (?P<src_mac>{MAC_ADDRESS}) (?P<dst_mac>{MAC_ADDRESS})"
_MACS_DOC = " <src-mac> <dst-mac>"
_PAIR_V4 = (
    rf" (?P<source>{IPV4_ADDRESS}) (?P<destination>{IPV4_ADDRESS}) (?P<protocol>\d+)"
)
_PAIR_V6 = (
    rf" (?P<source>{IPV6}) (?P<destination>{IPV6})"
    r" (?P<flow_label>\d+) (?P<next_header>\d+)"
)
_PAIR_PORTS = r" (?P<src_port>\d+) (?P<dst_port>\d+)"


@register(
    OS.CISCO_IOSXE,
    _PAIR_CHANNEL + "mac-ip-protocol-v4" + _MACS + _PAIR_V4,
    doc_template=_PAIR_DOC + "mac-ip-protocol-v4" + _MACS_DOC + _V4_DOC,
)
@register(
    OS.CISCO_IOSXE,
    _PAIR_CHANNEL + "mac-ip-protocol-port-v4" + _MACS + _PAIR_V4 + _PAIR_PORTS,
    doc_template=_PAIR_DOC
    + "mac-ip-protocol-port-v4"
    + _MACS_DOC
    + _V4_DOC
    + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    _PAIR_CHANNEL + "mac-ip-fl-nh-v6" + _MACS + _PAIR_V6,
    doc_template=_PAIR_DOC + "mac-ip-fl-nh-v6" + _MACS_DOC + _V6_DOC,
)
@register(
    OS.CISCO_IOSXE,
    _PAIR_CHANNEL + "mac-ip-fl-nh-port-v6" + _MACS + _PAIR_V6 + _PAIR_PORTS,
    doc_template=_PAIR_DOC + "mac-ip-fl-nh-port-v6" + _MACS_DOC + _V6_DOC + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    _PAIR_CHANNEL + "mac-vlan-ip-protocol-v4" + _MACS + _VLAN + _PAIR_V4,
    doc_template=_PAIR_DOC
    + "mac-vlan-ip-protocol-v4"
    + _MACS_DOC
    + " <vlan>"
    + _V4_DOC,
)
@register(
    OS.CISCO_IOSXE,
    _PAIR_CHANNEL
    + "mac-vlan-ip-protocol-port-v4"
    + _MACS
    + _VLAN
    + _PAIR_V4
    + _PAIR_PORTS,
    doc_template=_PAIR_DOC
    + "mac-vlan-ip-protocol-port-v4"
    + _MACS_DOC
    + " <vlan>"
    + _V4_DOC
    + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    _PAIR_CHANNEL + "mac-vlan-ip-fl-nh-v6" + _MACS + _VLAN + _PAIR_V6,
    doc_template=_PAIR_DOC + "mac-vlan-ip-fl-nh-v6" + _MACS_DOC + " <vlan>" + _V6_DOC,
)
@register(
    OS.CISCO_IOSXE,
    _PAIR_CHANNEL
    + "mac-vlan-ip-fl-nh-port-v6"
    + _MACS
    + _VLAN
    + _PAIR_V6
    + _PAIR_PORTS,
    doc_template=_PAIR_DOC
    + "mac-vlan-ip-fl-nh-port-v6"
    + _MACS_DOC
    + " <vlan>"
    + _V6_DOC
    + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    _PAIR_CHANNEL + "mac-vlanid" + _MACS + _VLAN,
    doc_template=_PAIR_DOC + "mac-vlanid" + _MACS_DOC + " <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "ip-protocol-v4" + _V4,
    doc_template=SWITCH_DOC + _DOC + "ip-protocol-v4" + _V4_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "ip-protocol-port-v4" + _V4 + _PORTS,
    doc_template=SWITCH_DOC + _DOC + "ip-protocol-port-v4" + _V4_DOC + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "ip-fl-nh-v6" + _V6,
    doc_template=SWITCH_DOC + _DOC + "ip-fl-nh-v6" + _V6_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "ip-fl-nh-port-v6" + _V6 + _PORTS,
    doc_template=SWITCH_DOC + _DOC + "ip-fl-nh-port-v6" + _V6_DOC + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-ip-protocol-v4" + _SINGLE_MAC + _V4,
    doc_template=SWITCH_DOC + _DOC + "mac-ip-protocol-v4 <src-mac>" + _V4_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-ip-protocol-port-v4" + _SINGLE_MAC + _V4 + _PORTS,
    doc_template=SWITCH_DOC
    + _DOC
    + "mac-ip-protocol-port-v4 <src-mac>"
    + _V4_DOC
    + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-ip-fl-nh-v6" + _SINGLE_MAC + _V6,
    doc_template=SWITCH_DOC + _DOC + "mac-ip-fl-nh-v6 <src-mac>" + _V6_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-ip-fl-nh-port-v6" + _SINGLE_MAC + _V6 + _PORTS,
    doc_template=SWITCH_DOC
    + _DOC
    + "mac-ip-fl-nh-port-v6 <src-mac>"
    + _V6_DOC
    + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-vlan-ip-protocol-v4" + _MAC + _VLAN + _V4,
    doc_template=SWITCH_DOC
    + _DOC
    + "mac-vlan-ip-protocol-v4 <src-mac> <vlan>"
    + _V4_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-vlan-ip-protocol-port-v4" + _MAC + _VLAN + _V4 + _PORTS,
    doc_template=SWITCH_DOC
    + _DOC
    + "mac-vlan-ip-protocol-port-v4 <src-mac> <vlan>"
    + _V4_DOC
    + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-vlan-ip-fl-nh-v6" + _MAC + _VLAN + _V6,
    doc_template=SWITCH_DOC + _DOC + "mac-vlan-ip-fl-nh-v6 <src-mac> <vlan>" + _V6_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-vlan-ip-fl-nh-port-v6" + _MAC + _VLAN + _V6 + _PORTS,
    doc_template=SWITCH_DOC
    + _DOC
    + "mac-vlan-ip-fl-nh-port-v6 <src-mac> <vlan>"
    + _V6_DOC
    + _PORTS_DOC,
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-vlanid" + _MAC + _VLAN,
    doc_template=SWITCH_DOC + _DOC + "mac-vlanid <src-mac> <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-addr" + _MAC,
    doc_template=SWITCH_DOC + _DOC + "mac-addr <src-mac>",
)
@register(
    OS.CISCO_IOSXE,
    MODE + _CHANNEL + "mac-addr" + _MAC + r" (?P<dst_mac>[^\s|]+)",
    doc_template=MODE_DOC + _DOC + "mac-addr <src-mac> <dst-mac>",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + _CHANNEL + "mac-addr" + _MAC + r" (?P<dst_mac>[^\s|]+)",
    doc_template=SWITCH_DOC + _DOC + "mac-addr <src-mac> <dst-mac>",
)
class ShowPlatformSoftwareFedEtherchannelLoadBalanceParser(
    BaseParser[
        ShowPlatformSoftwareFedEtherchannelLoadBalanceResult,
        "ShowPlatformSoftwareFedEtherchannelLoadBalanceResultWithNulls",
    ]
):
    """Parse FED EtherChannel load-balancing decisions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.LAG}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedEtherchannelLoadBalanceResult:
        """Read EtherChannel load-balancing decisions."""
        lines = report(output)
        port = lines.expect(rf"Dest Port:\s*:\s*({INTERFACE_NAME})")
        lines.finish()
        return {"dest_port": interface(port[1])}
