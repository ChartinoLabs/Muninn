"""Parse IOS-XE FED Insight SG-ACL policy usage."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    insight_lines,
)
from muninn.parsers.iosxe._security import NUMBER
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_sgacl_usage_aux import (  # noqa: E501
        ShowFedInsightSgaclUsageAuxResultWithNulls,
    )


class PolicyEntries(TypedDict):
    """Reported policy entry usage and limit."""

    used: NotRequired[int]
    max: NotRequired[int]


class ShowFedInsightSgaclUsageAuxResult(TypedDict):
    """SG-ACL policy usage."""

    device_id: str
    policy_entries: PolicyEntries


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sgacl_usage_aux\((?P<device_id>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "sgacl_usage_aux(<device-id>)",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"sgacl_usage_aux\((?P<device_id>[^()|\s]+)\)",
    doc_template=MODE_DOC + "sgacl_usage_aux(<device-id>)",
)
class ShowFedInsightSgaclUsageAuxParser(
    BaseParser[
        ShowFedInsightSgaclUsageAuxResult, "ShowFedInsightSgaclUsageAuxResultWithNulls"
    ]
):
    """Parse FED Insight SG-ACL policy usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightSgaclUsageAuxResult:
        """Read SG-ACL policy usage."""
        lines = insight_lines(output)
        device = lines.expect(r"-+ SG-ACL Usage for Device ID (\d+) -+")
        counts = lines.expect(rf"Policy Entries\s*:\s*Used = {NUMBER}, Max = {NUMBER}")
        lines.finish()
        entries = PolicyEntries()
        if counts[1]:
            entries["used"] = int(counts[1])
        if counts[2]:
            entries["max"] = int(counts[2])
        return {"device_id": device[1], "policy_entries": entries}
