"""Parse IOS-XE show dot1x all count output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dot1x_all_count import ShowDot1xAllCountResultWithNulls


class ShowDot1xAllCountResult(TypedDict):
    """Reported dot1x session counts."""

    authorized_clients: NotRequired[int]
    unauthorized_clients: NotRequired[int]
    total_clients: NotRequired[int]


@register(OS.CISCO_IOSXE, "show dot1x all count")
class ShowDot1xAllCountParser(
    BaseParser[ShowDot1xAllCountResult, "ShowDot1xAllCountResultWithNulls"]
):
    """Parse show dot1x all count on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDot1xAllCountResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        lines.expect("Number of Dot1x sessions")
        lines.expect("-+")
        result = ShowDot1xAllCountResult()
        if (count := lines.number(r"Authorized Clients\s*=\s*(.+)")) is not None:
            result["authorized_clients"] = count
        if (count := lines.number(r"UnAuthorized Clients\s*=\s*(.+)")) is not None:
            result["unauthorized_clients"] = count
        if (count := lines.number(r"Total No of Client\s*=\s*(.+)")) is not None:
            result["total_clients"] = count
        lines.finish()
        if not result:
            raise ValueError("No dot1x session counts")
        return result
