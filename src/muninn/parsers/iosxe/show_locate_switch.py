"""Parse IOS-XE show locate switch output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_locate_switch import ShowLocateSwitchResultWithNulls


class ShowLocateSwitchResult(TypedDict):
    """Switch locator status."""

    status: str


@register(OS.CISCO_IOSXE, "show locate switch")
class ShowLocateSwitchParser(
    BaseParser[ShowLocateSwitchResult, "ShowLocateSwitchResultWithNulls"]
):
    """Parse show locate switch output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowLocateSwitchResult:
        """Extract the reported values."""
        lines = Lines.from_rows(cli_lines(output))
        status = lines.expect(r"(?i)Locate switch (.+)!!")[1]
        lines.finish()
        return {"status": status}
