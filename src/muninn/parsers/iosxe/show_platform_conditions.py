"""Parse IOS-XE show platform conditions output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_conditions import (
        ShowPlatformConditionsResultWithNulls,
    )


Feature = Annotated[str, SchemaDoc("Conditional debug feature.")]
DebugType = Annotated[str, SchemaDoc("Conditional debug type.")]
Submode = Annotated[str, SchemaDoc("Feature submode.")]


class DebugSetting(TypedDict):
    """Debug verbosity for one submode."""

    level: NotRequired[str]


class ShowPlatformConditionsResult(TypedDict, total=False):
    """Conditional debugging state and feature settings."""

    global_state: str
    features: dict[Feature, dict[DebugType, dict[Submode, DebugSetting]]]


_STATE = re.compile(r"Conditional Debug Global State:\s*(.+)")
_RULE = re.compile(r"-+\|-+\|-+\|-+")


def _rows(output: str) -> list[str]:
    rows: list[str] = []
    for raw in cli_lines(output, aligned=True):
        # Long names can occupy a line above the indented type and submode.
        if raw.startswith(" " * 13) and rows and re.fullmatch(r"[\w.-]{13,}", rows[-1]):
            rows[-1] += "  " + raw.strip()
        else:
            rows.append(raw.strip())
    return rows


def _setting(result: ShowPlatformConditionsResult, line: str) -> None:
    cells = re.split(r"\s{2,}", line)
    # A full column may leave only one space before the next field.
    if len(cells) != 4 and len(line) > 27 and line[13].isspace() and line[27].isspace():
        cells = [
            line[:13].strip(),
            line[14:27].strip(),
            line[28:122].strip(),
            line[122:].strip(),
        ]
    if len(cells) != 4 or not all(cells[:3]):
        raise ValueError(f"Invalid conditional debug row: {line}")
    feature, kind, submode, level = cells
    entry = DebugSetting()
    if not is_placeholder(level):
        entry["level"] = level
    types = result.setdefault("features", {}).setdefault(feature, {})
    add(types.setdefault(kind, {}), submode, entry, line)


@register(OS.CISCO_IOSXE, "show platform conditions")
class ShowPlatformConditionsParser(
    BaseParser[ShowPlatformConditionsResult, "ShowPlatformConditionsResultWithNulls"]
):
    """Parse show platform conditions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformConditionsResult:
        """Extract the reported values."""
        result = ShowPlatformConditionsResult()
        table = False
        for line in _rows(output):
            heading = " ".join(line.split())
            if match := _STATE.fullmatch(line):
                if "global_state" in result:
                    raise ValueError(f"Duplicate global state: {line}")
                if not is_placeholder(match[1]):
                    result["global_state"] = match[1]
            elif heading == "Feature Type Submode Level" or _RULE.fullmatch(line):
                table = True
            elif table:
                _setting(result, line)
            else:
                raise ValueError(f"Unexpected conditional debug data: {line}")
        if not result:
            raise ValueError("No conditional debug data")
        return result
