"""Parse IOS-XE onboard continuous message logs."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._logging_onboard import table_rows
from muninn.parsers.iosxe.show_logging_onboard_rp_active_message_detail import (
    ContinuousMessageEntry,
    _parse_continuous_line,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_logging_onboard_message_continuous import (
        ShowLoggingOnboardMessageContinuousResultWithNulls,
    )


class ShowLoggingOnboardMessageContinuousResult(TypedDict):
    """Messages in printed order, including events in the same second."""

    continuous_messages: list[ContinuousMessageEntry]


@register(
    OS.CISCO_IOSXE,
    r"show logging onboard rp (?P<mode>\S+) message continuous",
    doc_template="show logging onboard rp <mode> message continuous",
)
@register(
    OS.CISCO_IOSXE,
    r"show logging onboard switch (?P<switch>\S+) rp active message continuous",
    doc_template="show logging onboard switch <switch> rp active message continuous",
)
class ShowLoggingOnboardMessageContinuousParser(
    BaseParser[
        ShowLoggingOnboardMessageContinuousResult,
        "ShowLoggingOnboardMessageContinuousResultWithNulls",
    ]
):
    """Read the standalone message table using the detail parser's row format."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LOGGING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingOnboardMessageContinuousResult:
        """Require every row in the continuous log to be a message."""
        rows = table_rows(
            output,
            "ERROR MESSAGE CONTINUOUS INFORMATION",
            "MM/DD/YYYY HH:MM:SS Facility-Sev-Name",
        )
        messages = []
        for line in rows:
            message = _parse_continuous_line(line)
            if message is None:
                raise ValueError(f"Invalid continuous message: {line}")
            messages.append(message)
        return {"continuous_messages": messages}
