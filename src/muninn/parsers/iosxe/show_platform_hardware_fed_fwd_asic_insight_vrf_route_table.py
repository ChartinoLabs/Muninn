"""Parse IOS-XE FED Insight VRF route destinations."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    SWITCH,
    SWITCH_DOC,
    IpVersion,
    VrfGid,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_vrf_route_table import (  # noqa: E501
        ShowFedInsightVrfRouteTableResultWithNulls,
    )


class Route(TypedDict):
    """VRF route destinations."""

    dest_type: NotRequired[str]
    dest_id: NotRequired[str]
    dest_info: NotRequired[str]
    class_id: NotRequired[str]
    drop: NotRequired[bool | str]
    route_user_data: NotRequired[str]


class ShowFedInsightVrfRouteTableResult(TypedDict):
    """VRF route destinations."""

    vrfs: dict[VrfGid, dict[IpVersion, dict[Prefix, Route]]]


_HEADER = (
    "vrf_gid ip_version ip_prefix dest_type dest_id dest_info class_id drop "
    "route_user_data"
)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"vrf_route_table",
    doc_template=SWITCH_DOC + "vrf_route_table",
)
class ShowFedInsightVrfRouteTableParser(
    BaseParser[
        ShowFedInsightVrfRouteTableResult, "ShowFedInsightVrfRouteTableResultWithNulls"
    ]
):
    """Parse FED Insight VRF route destinations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightVrfRouteTableResult:
        """Read the reported VRF route destinations."""
        vrfs: dict[str, dict[str, dict[str, Route]]] = {}
        for row in rows(output, _HEADER):
            entries = vrfs.setdefault(row.key("vrf_gid"), {}).setdefault(
                row.key("ip_version"), {}
            )
            key = row.key("ip_prefix", rf"{IP_ADDRESS}/\d+")
            add(entries, key, row.entry(Route), row.line)
        return {"vrfs": vrfs}
