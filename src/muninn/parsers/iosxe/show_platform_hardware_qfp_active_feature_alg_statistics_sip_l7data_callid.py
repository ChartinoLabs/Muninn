"""Parse IOS-XE QFP SIP dialog lookup results."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_alg_statistics_sip_l7data_callid import (  # noqa: E501
        QfpAlgSipL7dataCallidResultWithNulls,
    )


class QfpAlgSipL7dataCallidResult(TypedDict):
    """Call ID and reported SIP dialog lookup status."""

    call_id: str
    dialog_information: NotRequired[str]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature "
    r"alg statistics sip l7data callid (?P<call_id>[^\s|]+)",
    doc_template="show platform hardware qfp active feature "
    "alg statistics sip l7data callid <call-id>",
)
class QfpAlgSipL7dataCallidParser(
    BaseParser[QfpAlgSipL7dataCallidResult, "QfpAlgSipL7dataCallidResultWithNulls"]
):
    """Parse SIP dialog lookup results."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAlgSipL7dataCallidResult:
        """Read SIP dialog lookup results from CLI output."""
        lines = Lines(
            output,
            "show platform hardware qfp active feature "
            r"alg statistics sip l7data callid \S+",
        )
        call_id = lines.expect(r"Call-ID:\s*(\S+)")[1]
        result = QfpAlgSipL7dataCallidResult(call_id=call_id)
        if status := lines.value(r"SIP dialog information (.+)"):
            result["dialog_information"] = status
        lines.finish()
        return result
