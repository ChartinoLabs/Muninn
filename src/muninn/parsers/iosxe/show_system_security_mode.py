"""Parse IOS-XE show system security mode output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_system_security_mode import (
        ShowSystemSecurityModeResultWithNulls,
    )


class ShowSystemSecurityModeResult(TypedDict):
    """Current system security mode."""

    system_security_mode: str


@register(OS.CISCO_IOSXE, "show system security mode")
class ShowSystemSecurityModeParser(
    BaseParser[ShowSystemSecurityModeResult, "ShowSystemSecurityModeResultWithNulls"]
):
    """Parse show system security mode."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowSystemSecurityModeResult:
        """Read show system security mode output."""
        lines = Lines(command_body(output, "show system security mode"))
        mode = lines.expect(r"System Security Mode\s*:\s*(.+)")
        lines.finish()
        return {"system_security_mode": mode[1]}
