"""Parse IOS-XE show smartpower children output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_smartpower_children import (
        ShowSmartpowerChildrenResultWithNulls,
    )


ChildName = Annotated[str, SchemaDoc("SmartPower child name.")]


class Child(TypedDict):
    """Power usage and role of a child."""

    interface: NotRequired[str]
    role: str
    usage_w: NotRequired[float]
    category: str
    level: NotRequired[int]
    importance: NotRequired[int]
    type: NotRequired[str]


class Subtotals(TypedDict):
    """Reported usage by category."""

    consumer_w: float
    meter_w: float
    producer_w: NotRequired[float]


class ShowSmartpowerChildrenResult(TypedDict):
    """SmartPower children and printed totals."""

    children: dict[ChildName, Child]
    subtotals: NotRequired[Subtotals]
    total_w: NotRequired[float]
    count: NotRequired[int]


_ROW = re.compile(
    rf"(?:(?P<port>{INTERFACE_NAME})\s+|\s+)(.+?)\s+(\S+)\s+"
    rf"(?:(\d+(?:\.\d+)?)|{PLACEHOLDER})\s+\(W\)\s+(\S+)\s+"
    rf"{NUMBER}\s+{NUMBER}(?:\s+(\S+))?"
)


def _child(row: re.Match[str]) -> Child:
    port, role, _, usage, category, level, importance, kind = row.groups()
    entry = Child(role=role, category=category)
    if usage:
        entry["usage_w"] = float(usage)
    if level:
        entry["level"] = int(level)
    if importance:
        entry["importance"] = int(importance)
    if kind and not re.fullmatch(PLACEHOLDER, kind):
        entry["type"] = kind
    if port:
        entry["interface"] = canonical_interface_name(port, os=OS.CISCO_IOSXE)
    return entry


def _children(lines: Lines) -> dict[str, Child]:
    children: dict[str, Child] = {}
    while lines.rows and not lines.next_line.startswith(("Subtotals:", "Total:")):
        line = lines.rows.popleft()
        if INTERFACE_NAME_RE.fullmatch(line) and lines.next_line.startswith(" "):
            line += " " + lines.rows.popleft()
        row = _ROW.fullmatch(line)
        if not row:
            raise ValueError(f"Invalid SmartPower child: {line}")
        add(children, row[3], _child(row), line)
    if not children:
        raise ValueError("Missing SmartPower children")
    return children


@register(OS.CISCO_IOSXE, "show smartpower children")
class ShowSmartpowerChildrenParser(
    BaseParser[ShowSmartpowerChildrenResult, "ShowSmartpowerChildrenResultWithNulls"]
):
    """Parse show smartpower children output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.POE, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSmartpowerChildrenResult:
        """Extract the reported values."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.expect("Module/")
        lines.expect(r"Interface\s+Role\s+Name\s+Usage\s+Category\s+Lvl\s+Imp\s+Type")
        lines.expect(r"[- ]+")
        result = ShowSmartpowerChildrenResult(children=_children(lines))
        if row := lines.take(
            r"Subtotals: \(Consumer: (\d+(?:\.\d+)?) \(W\),"
            r" Meter: (\d+(?:\.\d+)?) \(W\),"
            r"(?: Producer: (\d+(?:\.\d+)?) \(W\)\))?"
        ):
            subtotals = Subtotals(consumer_w=float(row[1]), meter_w=float(row[2]))
            if row[3]:
                subtotals["producer_w"] = float(row[3])
            result["subtotals"] = subtotals
        if total := lines.take(r"Total: (\d+(?:\.\d+)?) \(W\), Count: (\d+)"):
            result.update(total_w=float(total[1]), count=int(total[2]))
        lines.finish()
        return result
