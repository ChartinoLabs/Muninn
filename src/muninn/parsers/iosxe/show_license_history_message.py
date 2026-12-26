"""Parse IOS-XE licensing message history."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_history_message import (
        ShowLicenseHistoryMessageResultWithNulls,
    )

MessageType = Annotated[str, SchemaDoc("Licensing message category.")]


class History(TypedDict):
    """Order and explicitly reported history for each message category."""

    order: str
    messages: dict[MessageType, list[str]]


class ShowLicenseHistoryMessageResult(TypedDict):
    """Licensing and import message histories."""

    message_history: NotRequired[History]
    import_message_history: NotRequired[History]


def _history(order: str, rows: list[str]) -> History:
    history = History(order=order, messages={})
    for heading, lines in blocks(rows, r"([^:]+):"):
        if lines not in (["No past history"], ["No past Import history"]):
            raise ValueError(f"Unexpected history for {heading[0]} {lines}")
        add(history["messages"], heading[1], [], heading[0])
    if not history["messages"]:
        raise ValueError("Missing message categories")
    return history


@register(OS.CISCO_IOSXE, "show license history message")
class ShowLicenseHistoryMessageParser(
    BaseParser[
        ShowLicenseHistoryMessageResult, "ShowLicenseHistoryMessageResultWithNulls"
    ]
):
    """Parse IOS-XE licensing message history."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseHistoryMessageResult:
        """Report empty histories only for categories explicitly marked as empty."""
        lines = [line for line in cli_lines(output) if line.strip("=")]
        fields: dict[str, History] = {}
        for header, rows in blocks(lines, r"(Import )?Message History \((.+)\):"):
            key = "import_message_history" if header[1] else "message_history"
            add(fields, key, _history(header[2], rows), header[0])
        if not fields:
            raise ValueError("Missing message history")
        return cast(ShowLicenseHistoryMessageResult, fields)
