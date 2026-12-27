"""Parse IOS-XE FED Insight SGT mapping status by VRF and prefix."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import report
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    VrfGid,
    table,
)
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_s1_sgt_mapping_status import (  # noqa: E501
        ShowFedInsightS1SgtMappingStatusResultWithNulls,
    )


class Mapping(TypedDict):
    """Security group tag for a VRF prefix."""

    sgt: NotRequired[int]
    ip_version: NotRequired[int]
    vrf_cookie: NotRequired[str]


class ShowFedInsightS1SgtMappingStatusResult(TypedDict):
    """SGT mapping status by VRF and prefix."""

    vrfs: dict[VrfGid, dict[Prefix, Mapping]]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"s1_sgt_mapping_status_v4\((?P<devid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "s1_sgt_mapping_status_v4(<devid>)",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"s1_sgt_mapping_status_v6\((?P<devid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "s1_sgt_mapping_status_v6(<devid>)",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"s1_sgt_mapping_status_v6\((?P<devid>[^()|\s]+)\)",
    doc_template=MODE_DOC + "s1_sgt_mapping_status_v6(<devid>)",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"s1_sgt_mapping_status_v6",
    doc_template=SWITCH_DOC + "s1_sgt_mapping_status_v6",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"s1_sgt_mapping_status_v6",
    doc_template=MODE_DOC + "s1_sgt_mapping_status_v6",
)
class ShowFedInsightS1SgtMappingStatusParser(
    BaseParser[
        ShowFedInsightS1SgtMappingStatusResult,
        "ShowFedInsightS1SgtMappingStatusResultWithNulls",
    ]
):
    """Parse FED Insight SGT mapping status by VRF and prefix."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightS1SgtMappingStatusResult:
        """Read SGT mapping status by VRF and prefix."""
        lines = report(output)
        result = ShowFedInsightS1SgtMappingStatusResult(vrfs={})
        for row in table(lines, "sgt ip_address ip_version vrf_gid vrf_cookie"):
            vrf = result["vrfs"].setdefault(row.key("vrf_gid"), {})
            prefix = row.key("ip_address", rf"{IP_ADDRESS}/\d+")
            add(vrf, prefix, row.entry(Mapping), row.line)
        lines.finish()
        return result
