"""Parse IOS-XE FED Insight VRF next hops."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, VrfGid, rows
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_vrf_next_hops import (  # noqa: E501
        ShowFedInsightVrfNextHopsResultWithNulls,
    )


NextHopGid = Annotated[str, SchemaDoc("Next hop global ID.")]


class NextHop(TypedDict):
    """VRF next hops."""

    nhop_type: NotRequired[str]
    mac_address: NotRequired[str]
    l3_port_gid: NotRequired[str]
    l3_port_type: NotRequired[str]
    ether_port_oid: NotRequired[str]


class ShowFedInsightVrfNextHopsResult(TypedDict):
    """VRF next hops."""

    vrfs: dict[VrfGid, dict[NextHopGid, NextHop]]


_HEADER = (
    "vrf_gid nhop_gid nhop_type mac_address l3_port_gid l3_port_type ether_port_oid"
)


@register(
    OS.CISCO_IOSXE, SWITCH + r"vrf_next_hops", doc_template=SWITCH_DOC + "vrf_next_hops"
)
class ShowFedInsightVrfNextHopsParser(
    BaseParser[
        ShowFedInsightVrfNextHopsResult, "ShowFedInsightVrfNextHopsResultWithNulls"
    ]
):
    """Parse FED Insight VRF next hops."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightVrfNextHopsResult:
        """Read the reported VRF next hops."""
        vrfs: dict[str, dict[str, NextHop]] = {}
        for row in rows(output, _HEADER):
            entries = vrfs.setdefault(row.key("vrf_gid"), {})
            key = row.key("nhop_gid")
            add(entries, key, row.entry(NextHop), row.line)
        return {"vrfs": vrfs}
