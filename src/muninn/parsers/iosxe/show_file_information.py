"""Parse IOS-XE 'show file information <file>' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._security import Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_file_information import (
        ShowFileInformationResultWithNulls,
    )


class ShowFileInformationResult(TypedDict):
    """File information including its filesystem prefix."""

    file: str
    type: NotRequired[str]


@register(
    OS.CISCO_IOSXE,
    r"show file information (?P<file>[^\s|]+)",
    doc_template="show file information <file>",
)
class ShowFileInformationParser(
    BaseParser[ShowFileInformationResult, "ShowFileInformationResultWithNulls"]
):
    """Read the file path and type."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFileInformationResult:
        """Read the file path and type."""
        lines = Lines("\n".join(cli_lines(output)))
        path = lines.expect(r"(.+):")
        kind = lines.expect(r"type is (\S+)\s+\[\]")
        lines.finish()
        result = ShowFileInformationResult(file=path[1])
        if has_value(kind[1]):
            result["type"] = kind[1]
        return result
