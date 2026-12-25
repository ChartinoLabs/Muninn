"""Parse IOS-XE show parser encrypt file status output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_parser_encrypt_file_status import (
        ShowParserEncryptFileStatusResultWithNulls,
    )


class ShowParserEncryptFileStatusResult(TypedDict):
    """File encryption status and format."""

    feature: str
    file_format: NotRequired[str]
    encryption_version: NotRequired[str]


@register(OS.CISCO_IOSXE, "show parser encrypt file status")
class ShowParserEncryptFileStatusParser(
    BaseParser[
        ShowParserEncryptFileStatusResult, "ShowParserEncryptFileStatusResultWithNulls"
    ]
):
    """Parse show parser encrypt file status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowParserEncryptFileStatusResult:
        """Read show parser encrypt file status output."""
        lines = Lines(command_body(output, "show parser encrypt file status"))
        result = ShowParserEncryptFileStatusResult(
            feature=lines.expect(r"Feature:\s+(.+)")[1]
        )
        if file_format := lines.value(r"File Format:\s+(.+)"):
            result["file_format"] = file_format
        if version := lines.value(r"Encryption Version:\s+(.+)"):
            result["encryption_version"] = version
        lines.finish()
        return result
