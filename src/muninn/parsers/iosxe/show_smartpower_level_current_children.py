"""Parse IOS-XE 'show smartpower level current children' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset, output_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_smartpower_level_current_children import (
        ShowSmartpowerLevelCurrentChildrenResultWithNulls,
    )


ChildName = Annotated[str, SchemaDoc("SmartPower child name.")]


class ChildEntry(TypedDict, total=False):
    """A child's interface, current power level, and power reading."""

    interface: str
    level: int
    value_watts: float


class ShowSmartpowerLevelCurrentChildrenResult(TypedDict):
    """Current power levels by child name, including peers without interfaces."""

    children: dict[ChildName, ChildEntry]


_ROW = re.compile(
    rf"({INTERFACE_NAME}|{MISSING})\s+(\S+)\s+({NUMBER})\s+"
    rf"(?:(\d+(?:\.\d+)?)\s*\(W\)|{MISSING}(?:\s*\(W\))?)"
)


def _rows(output: str) -> Iterator[tuple[str, re.Match[str]]]:
    lines = output_lines(output, "smartpower level current children")
    starts: list[int] = []
    for i, raw in enumerate(lines):
        if " ".join(raw.split()) == "Interface Name Level Value":
            starts = [m.start() for m in re.finditer(r"\S+", raw)]
            continue
        if SEPARATOR_DASH_SPACE_RE.fullmatch(raw):
            continue
        if not starts:
            raise ValueError(f"Missing SmartPower heading before: {raw}")
        # Long names and interfaces can leave the remaining cells on a new line.
        if i + 1 < len(lines) and _wrapped(raw, lines[i + 1], starts):
            lines[i + 1] = raw + " " + lines[i + 1].lstrip()
            continue
        # A peer with a long name can overflow even with no interface printed.
        if not raw[: starts[1]].strip():
            raw = "-" + raw[1:]
        match = match_columns(_ROW, raw, starts)
        if is_unset(match[2]):
            raise ValueError(f"Missing SmartPower child name: {raw}")
        yield raw, match


def _wrapped(line: str, following: str, starts: list[int]) -> bool:
    if INTERFACE_NAME_RE.fullmatch(line) and len(line) >= starts[1]:
        return following.startswith(" " * starts[1])
    return len(line) >= starts[2] and following.startswith(" " * starts[2])


@register(OS.CISCO_IOSXE, "show smartpower level current children")
class ShowSmartpowerLevelCurrentChildrenParser(
    BaseParser[
        ShowSmartpowerLevelCurrentChildrenResult,
        "ShowSmartpowerLevelCurrentChildrenResultWithNulls",
    ]
):
    """Parse current levels for SmartPower children."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSmartpowerLevelCurrentChildrenResult:
        """Use the name present on both interface and peer rows."""
        children: dict[str, ChildEntry] = {}
        for raw, match in _rows(output):
            interface, name, level, watts = match.groups()
            entry = ChildEntry()
            if not is_unset(interface):
                entry["interface"] = canonical_interface_name(
                    interface, os=OS.CISCO_IOSXE
                )
            if not is_unset(level):
                entry["level"] = int(level)
            if watts is not None:
                entry["value_watts"] = float(watts)
            add(children, name, entry, raw)
        if not children:
            raise ValueError("Missing SmartPower children")
        return {"children": children}
