"""Parse IOS-XE 'show switch stack-mode' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.patterns import MAC_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_switch_stack_mode import (
        ShowSwitchStackModeResultWithNulls,
    )


class SwitchEntry(TypedDict):
    """Stack mode and configured role for one member."""

    is_active: bool
    role: str
    mac_address: str
    hw_version: NotRequired[str]
    mode: str
    configured: NotRequired[str]
    state: NotRequired[str]


class ShowSwitchStackModeResult(TypedDict):
    """Stack mode by switch number."""

    switches: dict[SwitchNumber, SwitchEntry]


_ROW = re.compile(
    rf"(\*?)(\d+)\s+(\S+)\s+({MAC_ADDRESS})"
    r"(?:\s{1,8}(\S+))?\s+(\S+)(?:\s{1,9}(\S+))?(?:\s+(.+))?"
)
_HEADER = "Switch# Role Mac Address Version Mode Configured State"


@register(OS.CISCO_IOSXE, "show switch stack-mode")
class ShowSwitchStackModeParser(
    BaseParser[ShowSwitchStackModeResult, "ShowSwitchStackModeResultWithNulls"]
):
    """Parse 'show switch stack-mode' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSwitchStackModeResult:
        """Keep apostrophes attached to the displayed mode and role."""
        switches: dict[str, SwitchEntry] = {}
        for raw in output_lines(output, r"switch stack-mode"):
            line = raw.strip()
            if SEPARATOR_DASH_RE.fullmatch(line) or " ".join(line.split()) == _HEADER:
                continue
            match = _ROW.fullmatch(line)
            if not match or match[2] in switches:
                raise ValueError(f"Invalid or duplicate stack mode: {line}")
            marker, number, role, mac, version, mode, configured, state = match.groups()
            entry = SwitchEntry(
                is_active=bool(marker),
                role=role,
                mac_address=mac,
                mode=mode,
            )
            if state and not is_unset(state):
                entry["state"] = state
            if version and not is_unset(version):
                entry["hw_version"] = version
            if configured and not is_unset(configured):
                entry["configured"] = configured
            switches[number] = entry
        if not switches:
            raise ValueError("No stack modes")
        return {"switches": switches}
