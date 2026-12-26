"""Parse IOS-XE module memory usage."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import cli_lines, number_fields, sparse_row
from ._qfp_datapath import count_fields
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_memory import (
        ShowPlatformSoftwareMemoryResultWithNulls,
    )

ModuleName = Annotated[str, SchemaDoc("Memory module name or Summary.")]


class Module(TypedDict, total=False):
    """Memory and allocation counters for one module."""

    allocated: int
    requested: int
    overhead: int
    allocations: int
    failed: int
    frees: int


class ShowPlatformSoftwareMemoryResult(TypedDict):
    """Module names may repeat without a distinguishing identifier."""

    modules: dict[ModuleName, list[Module]]


def brief_row(lines: Lines, heading: str, pattern: str) -> re.Match[str]:
    """Use the column positions for blank counters and wrapped names."""
    line = lines.rows.popleft()
    if row := re.fullmatch(pattern, line):
        return row
    gaps = tuple(m.start() - 1 for m in re.finditer(r"\S+", heading))[1:]
    if len(line) >= gaps[0] and len(line.split()) == 1 and lines.rows:
        offsets = tuple(gap - gaps[0] - 1 for gap in gaps[1:])
        counts = sparse_row(lines.next_line, offsets)
        if row := re.fullmatch(pattern, line + " " + counts):
            lines.rows.popleft()
            return row
    if row := re.fullmatch(pattern, sparse_row(line, gaps)):
        return row
    # A full name can touch the first counter without a separator.
    start = gaps[0] + 1
    if line[start : start + 1].isdigit() and not line[start - 1].isspace():
        if row := re.fullmatch(pattern, line[:start] + " " + line[start:]):
            return row
    raise ValueError(f"Invalid memory row: {line}")


def brief_allocation(
    lines: Lines, heading: str
) -> tuple[re.Match[str], dict[str, int]]:
    """Read the four counters shared by the module and allocation type tables."""
    row = brief_row(
        lines, heading, rf"(\S+)\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}"
    )
    fields = count_fields(
        row.groups()[1:], "allocated", "requested", "allocations", "frees"
    )
    return row, fields


def _detail(lines: Lines) -> Module:
    amounts = lines.expect(
        rf"allocated:\s*{NUMBER},\s*requested:\s*{NUMBER},\s*overhead:\s*{NUMBER}"
    )
    fields = number_fields(amounts, "allocated", "requested", "overhead")
    # A final module can end after the allocation sizes.
    if counts := lines.take(
        rf"Allocations:\s*{NUMBER},\s*failed:\s*{NUMBER},\s*frees:\s*{NUMBER}"
    ):
        fields.update(number_fields(counts, "allocations", "failed", "frees"))
    return cast(Module, fields)


@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) RP active",
    doc_template="show platform software memory <process> RP active",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) switch active "
    r"(?P<slot>\S+)",
    doc_template="show platform software memory <process> switch active <slot>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) chassis active "
    r"(?P<slot>\S+)",
    doc_template="show platform software memory <process> chassis active <slot>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) RP active brief",
    doc_template="show platform software memory <process> RP active brief",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) switch active "
    r"(?P<slot>\S+) brief",
    doc_template="show platform software memory <process> switch active <slot> brief",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) chassis active "
    r"(?P<slot>\S+) brief",
    doc_template=(
        "show platform software memory <process> chassis active <slot> brief"
    ),
)
class ShowPlatformSoftwareMemoryParser(
    BaseParser[
        ShowPlatformSoftwareMemoryResult, "ShowPlatformSoftwareMemoryResultWithNulls"
    ]
):
    """Parse module memory usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareMemoryResult:
        """Read module memory usage."""
        lines = Lines.from_rows(cli_lines(output))
        brief = lines.take(r"module\s+allocated\s+requested\s+allocs\s+frees")
        if brief:
            lines.expect("-+")
        result = ShowPlatformSoftwareMemoryResult(modules={})
        while lines.rows:
            if brief:
                row, fields = brief_allocation(lines, brief[0])
                entry = cast(Module, fields)
            else:
                row = lines.expect(r"Module:\s*(\S+)")
                entry = _detail(lines)
            result["modules"].setdefault(row[1], []).append(entry)
        if not result["modules"]:
            raise ValueError("Missing memory modules")
        return result
