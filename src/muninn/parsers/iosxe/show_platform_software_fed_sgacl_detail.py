"""Parse IOS-XE FED global SGACL enforcement."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_access import fed_lines
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_sgacl_detail import (
        ShowPlatformSoftwareFedSgaclDetailResultWithNulls,
    )


class ShowPlatformSoftwareFedSgaclDetailResult(TypedDict):
    """Global enforcement state."""

    global_enforcement: str


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"sgacl detail"
    ),
    doc_template="show platform software fed switch <switch> sgacl detail",
)
class ShowPlatformSoftwareFedSgaclDetailParser(
    BaseParser[
        ShowPlatformSoftwareFedSgaclDetailResult,
        "ShowPlatformSoftwareFedSgaclDetailResultWithNulls",
    ]
):
    """Parse FED global SGACL enforcement."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSgaclDetailResult:
        """Read global SGACL enforcement."""
        lines = fed_lines(output)
        state = lines.expect(r"Global Enforcement:\s*(.+)")[1]
        lines.finish()
        if is_placeholder(state):
            raise ValueError("Missing enforcement state")
        return {"global_enforcement": state}
