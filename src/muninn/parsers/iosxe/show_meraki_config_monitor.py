"""Parse IOS-XE show meraki config monitor output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, counter_value, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_meraki_config_monitor import (
        ShowMerakiConfigMonitorResultWithNulls,
    )


XPath = Annotated[str, SchemaDoc("XPath affected by the change.")]


class ConfigChange(TypedDict):
    """Change time, reported counts and operations by XPath."""

    index: int
    config_change_utc: str
    total_xpaths_seen: NotRequired[int]
    displayed_xpaths: NotRequired[int]
    operations: dict[XPath, str]


class ShowMerakiConfigMonitorResult(TypedDict):
    """Meraki monitor state and local configuration history."""

    current_state: str
    local_config_changes: NotRequired[list[ConfigChange]]


_CHANGE = r"(\d+)\.\s+Config change \(UTC\):\s*(.+)"
_TOTAL = re.compile(r"Total number of xpaths seen:\s*(.+)")
_DISPLAY = re.compile(r"Displaying only first (.+) XPaths")


def _operations(rows: list[str]) -> dict[str, str]:
    operations: dict[str, str] = {}
    pairs = iter(rows)
    for line in pairs:
        if not (path := re.fullmatch(r"XPATH:\s*(/.+)", line)):
            raise ValueError(f"Expected XPath: {line}")
        row = next(pairs, "")
        if not (operation := re.fullmatch(r"Operation:\s*(\S.*)", row)):
            raise ValueError(f"Expected operation after {line}: {row}")
        add(operations, path[1], operation[1], line)
    return operations


def _change(header: re.Match[str], rows: list[str]) -> ConfigChange:
    change = ConfigChange(
        index=int(header[1]), config_change_utc=header[2], operations={}
    )
    if rows and (total := _TOTAL.fullmatch(rows[0])):
        if (seen := counter_value(total[1], rows.pop(0))) is not None:
            change["total_xpaths_seen"] = seen
    if rows and (display := _DISPLAY.fullmatch(rows[0])):
        if (shown := counter_value(display[1], rows.pop(0))) is not None:
            change["displayed_xpaths"] = shown
    if (
        not rows
        and change.get("displayed_xpaths", change.get("total_xpaths_seen")) != 0
    ):
        raise ValueError(f"Missing XPath operations: {header[0]}")
    change["operations"] = _operations(rows)
    return change


@register(OS.CISCO_IOSXE, "show meraki config monitor")
class ShowMerakiConfigMonitorParser(
    BaseParser[ShowMerakiConfigMonitorResult, "ShowMerakiConfigMonitorResultWithNulls"]
):
    """Parse show meraki config monitor."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowMerakiConfigMonitorResult:
        """Read the CLI output."""
        lines = [
            line for line in cli_lines(output) if not SEPARATOR_DASH_RE.fullmatch(line)
        ]
        if not lines or lines[0] != "Config Monitor":
            raise ValueError(f"Expected Config Monitor: {lines[:1]}")
        heading = "Local config changes:"
        end = lines.index(heading) if heading in lines else len(lines)
        fields = read_fields(
            lines[1:end], {"Current state": "current_state"}, set(), strict=True
        )
        if not fields:
            raise ValueError("Missing monitor state")
        result = ShowMerakiConfigMonitorResult(
            current_state=str(fields["current_state"])
        )
        if end < len(lines):
            changes: list[ConfigChange] = []
            indices: set[int] = set()
            for header, rows in blocks(lines[end + 1 :], _CHANGE):
                change = _change(header, rows)
                if change["index"] in indices:
                    raise ValueError(f"Duplicate change: {header[0]}")
                indices.add(change["index"])
                changes.append(change)
            if not changes:
                raise ValueError("Missing local changes")
            result["local_config_changes"] = changes
        return result
