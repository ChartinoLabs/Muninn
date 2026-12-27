"""Parse IOS-XE FED Insight unicast next hop attributes."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, TypeVar, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, insight_lines
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_l3u_nexthop import (  # noqa: E501
        ShowFedInsightL3UNexthopResultWithNulls,
    )


class FieldValue(TypedDict):
    """Decimal and hexadecimal hardware field representations."""

    decimal: NotRequired[int]
    hex: NotRequired[str]


class Payload(TypedDict):
    """Layer 2 forwarding and policy fields."""

    bd_mirror_cmd: NotRequired[FieldValue]
    eve_vid1: NotRequired[FieldValue]
    eve_vid2: NotRequired[FieldValue]
    l2_flood: NotRequired[FieldValue]
    l2_port: NotRequired[FieldValue]
    lif_policy_id: NotRequired[FieldValue]
    rtf_conf_set: NotRequired[FieldValue]


class TpidSaLsb(TypedDict):
    """Source address bits and TPID."""

    sa_lsb: NotRequired[FieldValue]
    tpid: NotRequired[FieldValue]


class SourceAddressBits(TypedDict):
    """Source address fields under l3_sa_lsb."""

    sa_prefix_index: NotRequired[FieldValue]
    tpid_sa_lsb: NotRequired[TpidSaLsb]


class Attributes(TypedDict):
    """L3 source address VLAN or L2 DLP attributes."""

    l3_sa_lsb: NotRequired[SourceAddressBits]


class ShowFedInsightL3UNexthopResult(TypedDict):
    """Unicast next hop attributes."""

    nh_gid: str
    nh_gid_hex: NotRequired[str]
    nh_da: NotRequired[str]
    nh_da_hex: NotRequired[str]
    nh_payload: NotRequired[Payload]
    l3_sa_vlan_or_l2_dlp_attr: NotRequired[Attributes]


_HEX = r"0x[\da-fA-F]+"


_Section = TypeVar("_Section", Payload, TpidSaLsb)


def _field(lines: Lines, name: str) -> FieldValue:
    match = lines.take(
        rf"{name}:\s*(?:{NUMBER}/(?:({_HEX})|{PLACEHOLDER})|{PLACEHOLDER})"
    )
    value = FieldValue()
    if match and match[1]:
        value["decimal"] = int(match[1])
    if match and match[2]:
        value["hex"] = match[2]
    return value


def _fields(lines: Lines, schema: type[_Section]) -> _Section:
    values = {
        name: value for name in schema.__annotations__ if (value := _field(lines, name))
    }
    return cast(_Section, values)


def _attributes(lines: Lines) -> Attributes:
    bits = SourceAddressBits()
    if lines.take("l3_sa_lsb:"):
        if index := _field(lines, "sa_prefix_index"):
            bits["sa_prefix_index"] = index
        if lines.take("tpid_sa_lsb:") and (tpid := _fields(lines, TpidSaLsb)):
            bits["tpid_sa_lsb"] = tpid
    return {"l3_sa_lsb": bits} if bits else {}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l3u_nexthop\((?P<nh_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l3u_nexthop(<nh-gid>)",
)
class ShowFedInsightL3UNexthopParser(
    BaseParser[
        ShowFedInsightL3UNexthopResult, "ShowFedInsightL3UNexthopResultWithNulls"
    ]
):
    """Parse FED Insight unicast next hop attributes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightL3UNexthopResult:
        """Read the reported unicast next hop attributes."""
        lines = insight_lines(output)
        gid = lines.expect(rf"Nexthop with nh_gid:\s*(\d+),(?:({_HEX})|{PLACEHOLDER})")
        result = ShowFedInsightL3UNexthopResult(nh_gid=gid[1])
        if gid[2]:
            result["nh_gid_hex"] = gid[2]
        lines.expect("Value:")
        mac = lines.take(
            rf"nh_da\(dmac\):\s*(?:(?:({MAC_ADDRESS_COLON})|{PLACEHOLDER})/"
            rf"(?:({_HEX})|{PLACEHOLDER})|{PLACEHOLDER})"
        )
        if mac and mac[1]:
            result["nh_da"] = mac[1]
        if mac and mac[2]:
            result["nh_da_hex"] = mac[2]
        if lines.take("nh_payload:") and (payload := _fields(lines, Payload)):
            result["nh_payload"] = payload
        if lines.take("l3_sa_vlan_or_l2_dlp_attr:") and (attrs := _attributes(lines)):
            result["l3_sa_vlan_or_l2_dlp_attr"] = attrs
        lines.finish()
        return result
