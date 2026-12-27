"""Parse IOS-XE FED Insight VRF route counts and uRPF settings."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    VrfGid,
    rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_vrf_properties import (  # noqa: E501
        ShowFedInsightVrfPropertiesResultWithNulls,
    )


class Vrf(TypedDict):
    """VRF route counts and uRPF settings."""

    vrf_cookie: NotRequired[str]
    ipv4_route_count: NotRequired[int]
    ipv6_route_count: NotRequired[int]
    urpf_allow_default: NotRequired[bool | str]


class ShowFedInsightVrfPropertiesResult(TypedDict):
    """VRF route counts and uRPF settings."""

    vrfs: dict[VrfGid, Vrf]


_HEADER = "vrf_gid vrf_cookie ipv4_route_count ipv6_route_count urpf_allow_default"


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"vrf_properties\(\)",
    doc_template=SWITCH_DOC + "vrf_properties()",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"vrf_properties\(\)",
    doc_template=MODE_DOC + "vrf_properties()",
)
class ShowFedInsightVrfPropertiesParser(
    BaseParser[
        ShowFedInsightVrfPropertiesResult, "ShowFedInsightVrfPropertiesResultWithNulls"
    ]
):
    """Parse FED Insight VRF route counts and uRPF settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightVrfPropertiesResult:
        """Read the reported VRF route counts and uRPF settings."""
        vrfs: dict[str, Vrf] = {}
        for row in rows(output, _HEADER):
            gid = row.key("vrf_gid")
            add(vrfs, gid, row.entry(Vrf), row.line)
        return {"vrfs": vrfs}
