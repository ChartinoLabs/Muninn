"""Parse IOS-XE FED Insight Layer 2 circuit profiles."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, AcGid, records
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_l2_attachment_circuit_l2_detail import (  # noqa: E501
        ShowFedInsightL2AttachmentCircuitL2DetailResultWithNulls,
    )


class Circuit(TypedDict):
    """Layer 2 circuit profiles."""

    ive: NotRequired[bool | str]
    stp_state: NotRequired[str]
    ing_qos_profile_oid: NotRequired[str]
    eg_qos_profile_oid: NotRequired[str]
    l2_copc_profile: NotRequired[str]


class ShowFedInsightL2AttachmentCircuitL2DetailResult(TypedDict):
    """Layer 2 circuit profiles."""

    circuits: dict[AcGid, Circuit]


_COLUMNS = {
    "l2_ac_gid": "l2_ac_gid",
    "ive": "ive",
    "stp_state": "stp_state",
    "ing_qos_profile_oid": "ing_qos_profile_oid",
    "eg_qos_profile_oid": "eg_qos_profile_oid",
    "l2_copc_profile": "l2_copc_profile",
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"l2_attachment_circuit_l2_detail\((?P<l2_ac_gid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "l2_attachment_circuit_l2_detail(<l2-ac-gid>)",
)
class ShowFedInsightL2AttachmentCircuitL2DetailParser(
    BaseParser[
        ShowFedInsightL2AttachmentCircuitL2DetailResult,
        "ShowFedInsightL2AttachmentCircuitL2DetailResultWithNulls",
    ]
):
    """Parse FED Insight Layer 2 circuit profiles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightL2AttachmentCircuitL2DetailResult:
        """Read the reported Layer 2 circuit profiles."""
        circuits: dict[str, Circuit] = {}
        for row in records(output, _COLUMNS, "l2_ac_gid"):
            gid = row.key("l2_ac_gid")
            add(circuits, gid, row.entry(Circuit), row.line)
        return {"circuits": circuits}
