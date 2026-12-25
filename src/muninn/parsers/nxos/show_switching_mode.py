"""Parse NX-OS 'show switching-mode' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.registry import register
from muninn.schema import ModuleNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_switching_mode import ShowSwitchingModeResultWithNulls


class ShowSwitchingModeResult(TypedDict):
    """Configured switching mode and operational mode by module."""

    configured_switching_mode: NotRequired[str]
    operational_modes: dict[ModuleNumber, str]


@register(OS.CISCO_NXOS, "show switching-mode")
class ShowSwitchingModeParser(
    BaseParser[ShowSwitchingModeResult, "ShowSwitchingModeResultWithNulls"]
):
    """Parse 'show switching-mode'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowSwitchingModeResult:
        """Read the CLI output."""
        configured = None
        modes: dict[str, str] = {}
        for line in lines(output, r"show switching-mode"):
            if " ".join(line.split()) == "Module Number Operational Mode":
                continue
            if setting := re.fullmatch(r"Configured switching mode:\s*(.+)", line):
                if configured is not None:
                    raise ValueError(f"Duplicate switching mode: {line}")
                configured = setting[1]
            elif row := re.fullmatch(r"(\d+)\s+(.+)", line):
                insert(modes, row[1], row[2], line)
            else:
                raise ValueError(f"Invalid switching mode: {line}")
        if not modes:
            raise ValueError("Missing switching modes")
        result: ShowSwitchingModeResult = {"operational_modes": modes}
        if configured and not placeholder(configured):
            result["configured_switching_mode"] = configured
        return result
