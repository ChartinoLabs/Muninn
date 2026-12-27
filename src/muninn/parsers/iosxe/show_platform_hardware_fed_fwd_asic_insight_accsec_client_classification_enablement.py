"""Parse IOS-XE FED Insight client classification bits by ASIC and system port."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import SysportGid, summary_lines
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, table
from muninn.parsers.iosxe._fed_punt import Asic
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_accsec_client_classification_enablement import (  # noqa: E501
        ShowFedInsightAccsecClientClassificationEnablementResultWithNulls,
    )


class Port(TypedDict):
    """System port entry and client classification bit."""

    no: NotRequired[int]
    npp_attrib_index: NotRequired[str]
    client_classification: NotRequired[str]


class ShowFedInsightAccsecClientClassificationEnablementResult(TypedDict):
    """Client classification bits by ASIC and system port."""

    asics: dict[Asic, dict[SysportGid, Port]]


_HEADER = "no sysport_gid npp_attrib_index client_classification"


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"accsec_client_classification_enablement\(\)",
    doc_template=SWITCH_DOC + "accsec_client_classification_enablement()",
)
class ShowFedInsightAccsecClientClassificationEnablementParser(
    BaseParser[
        ShowFedInsightAccsecClientClassificationEnablementResult,
        "ShowFedInsightAccsecClientClassificationEnablementResultWithNulls",
    ]
):
    """Parse FED Insight client classification bits by ASIC and system port."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowFedInsightAccsecClientClassificationEnablementResult:
        """Read client classification bits by ASIC and system port."""
        lines = summary_lines(output)
        result = ShowFedInsightAccsecClientClassificationEnablementResult(asics={})
        while lines.rows:
            title = lines.expect(
                r"ASIC - (\d+) : Summary with client_classification bit"
            )
            ports: dict[str, Port] = {}
            for row in table(lines, _HEADER):
                gid = row.key("sysport_gid")
                add(ports, gid, row.entry(Port), row.line)
            add(result["asics"], title[1], ports, title[0])
        if not result["asics"]:
            raise ValueError("Missing client classification summary")
        return result
