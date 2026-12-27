"""Parse IOS-XE FED Insight VRF port bindings."""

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
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_vrf_ports import (  # noqa: E501
        ShowFedInsightVrfPortsResultWithNulls,
    )


class Port(TypedDict):
    """VRF port bindings."""

    vrf_cookie: NotRequired[str]
    l3_port_type: NotRequired[str]
    mac_address: NotRequired[str]
    ether_port_oid: NotRequired[str]
    l3_ac_ing_vlan_tag1: NotRequired[int]
    l3_ac_egr_vlan_tag1: NotRequired[int]


class ShowFedInsightVrfPortsResult(TypedDict):
    """VRF port bindings."""

    vrfs: dict[VrfGid, dict[PortGid, Port]]


_HEADER = (
    "vrf_gid vrf_cookie l3_port_gid l3_port_type mac_address ether_port_oid "
    "l3_ac_ing_vlan_tag1 l3_ac_egr_vlan_tag1"
)


@register(OS.CISCO_IOSXE, SWITCH + r"vrf_ports", doc_template=SWITCH_DOC + "vrf_ports")
class ShowFedInsightVrfPortsParser(
    BaseParser[ShowFedInsightVrfPortsResult, "ShowFedInsightVrfPortsResultWithNulls"]
):
    """Parse FED Insight VRF port bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightVrfPortsResult:
        """Read the reported VRF port bindings."""
        vrfs: dict[str, dict[str, Port]] = {}
        for row in rows(output, _HEADER):
            entries = vrfs.setdefault(row.key("vrf_gid"), {})
            key = row.key("l3_port_gid")
            add(entries, key, row.entry(Port), row.line)
        return {"vrfs": vrfs}
