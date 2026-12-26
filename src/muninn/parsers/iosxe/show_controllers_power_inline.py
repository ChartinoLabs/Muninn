"""Parse IOS-XE show controllers power inline output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_power_inline import (
        ShowControllersPowerInlineResultWithNulls,
    )


class ShowControllersPowerInlineResult(TypedDict):
    """File patterns for PoE diagnostics."""

    controller_registers: NotRequired[str]
    firmware_logs: NotRequired[str]


@register(OS.CISCO_IOSXE, "show controllers power inline")
class ShowControllersPowerInlineParser(
    BaseParser[
        ShowControllersPowerInlineResult, "ShowControllersPowerInlineResultWithNulls"
    ]
):
    """Parse show controllers power inline."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.POE})

    @classmethod
    def parse(cls, output: str) -> ShowControllersPowerInlineResult:
        """Read show controllers power inline output."""
        lines = Lines(output, "show controllers power inline")
        result = ShowControllersPowerInlineResult()
        if registers := lines.value(r"For PoE controller registers refer to (\S+)"):
            result["controller_registers"] = registers
        if logs := lines.value(r"For PoE firmware logs refer to (\S+)"):
            result["firmware_logs"] = logs
        lines.finish()
        if not result:
            raise ValueError("Missing PoE paths")
        return result
