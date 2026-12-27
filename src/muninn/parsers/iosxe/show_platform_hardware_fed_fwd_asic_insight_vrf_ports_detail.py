"""Parse IOS-XE FED Insight VRF port details."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    SWITCH,
    SWITCH_DOC,
    PortGid,
    VrfGid,
    rows,
)
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_vrf_ports_detail import (  # noqa: E501
        ShowFedInsightVrfPortsDetailResultWithNulls,
    )


class Port(TypedDict):
    """VRF port details."""

    l3_port_type: NotRequired[str]
    ether_port_oid: NotRequired[str]
    mac_address: NotRequired[list[str]]
    active_state: NotRequired[str]
    urpf_mode: NotRequired[str]
    l3_ac_ing_vlan_tag1: NotRequired[int]
    l3_ac_egr_vlan_tag1: NotRequired[int]


class ShowFedInsightVrfPortsDetailResult(TypedDict):
    """VRF port details."""

    vrfs: dict[VrfGid, dict[PortGid, Port]]


_HEADER = (
    "vrf_gid l3_port_gid l3_port_type ether_port_oid mac_address active_state "
    "urpf_mode l3_ac_ing_vlan_tag1 l3_ac_egr_vlan_tag1"
)


def _macs(value: str) -> list[str]:
    mac = rf"'{MAC_ADDRESS_COLON}'"
    if not re.fullmatch(rf"\[{mac}(?:,\s*{mac})*\]", value):
        raise ValueError(f"Invalid MAC list: {value}")
    return re.findall(MAC_ADDRESS_COLON, value)


def _tag(value: str) -> int | None:
    if not (match := re.fullmatch(r"\{'val':\s*([^{}]*)\}", value)):
        raise ValueError(f"Invalid VLAN tag: {value}")
    return counter_value(match[1].strip(), value)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"vrf_ports_detail",
    doc_template=SWITCH_DOC + "vrf_ports_detail",
)
class ShowFedInsightVrfPortsDetailParser(
    BaseParser[
        ShowFedInsightVrfPortsDetailResult,
        "ShowFedInsightVrfPortsDetailResultWithNulls",
    ]
):
    """Parse FED Insight VRF port details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightVrfPortsDetailResult:
        """Read the reported VRF port details."""
        vrfs: dict[str, dict[str, Port]] = {}
        for row in rows(output, _HEADER):
            entries = vrfs.setdefault(row.key("vrf_gid"), {})
            key = row.key("l3_port_gid")
            add(
                entries,
                key,
                row.entry(
                    Port,
                    mac_address=_macs,
                    l3_ac_ing_vlan_tag1=_tag,
                    l3_ac_egr_vlan_tag1=_tag,
                ),
                row.line,
            )
        return {"vrfs": vrfs}
