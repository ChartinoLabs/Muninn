"""Parse 'show processes memory shared' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._multicast import COUNT
from muninn.parsers.nxos._routing import row_fields
from muninn.parsers.nxos._tables import wrapped
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_processes_memory_shared import (
        ShowProcessesMemorySharedResultWithNulls,
    )


Component = Annotated[str, SchemaDoc("Shared memory component name.")]
MemoryAddress = Annotated[str, SchemaDoc("Shared memory segment address.")]


class Segment(TypedDict, total=False):
    """Segment usage and annotations in the size column."""

    size_kbytes: int
    size_flag: Annotated[str, SchemaDoc("+ for dynamic, * for non-default size.")]
    parenthesized_size_kbytes: int
    used_kbytes: int
    available_kbytes: int
    ref_count: int


class Totals(TypedDict, total=False):
    """Printed shared memory totals in MB."""

    size_mb: int
    used_mb: int
    available_mb: int


class ShowProcessesMemorySharedResult(TypedDict):
    """Shared memory by component and segment address."""

    components: dict[Component, dict[MemoryAddress, Segment]]
    totals: NotRequired[Totals]


_HEADERS = [
    "Component Shared Memory Size Used Available Ref",
    "Address (kbytes) (kbytes) (kbytes) Count",
]
_LEGEND = {
    "'+' - Dynamic shared memory segment.",
    "'*' - Non-default sized share memory segment.",
}
_ROW = re.compile(
    rf"(\S+?)\s*(0x[\da-fA-F]+)\s+(?P<size_kbytes>{COUNT})(?P<size_flag>[+*])?"
    rf"(?:\s+\((?P<parenthesized_size_kbytes>{COUNT})\))?\s+"
    rf"(?P<used_kbytes>{COUNT})\s+(?P<available_kbytes>{COUNT})\s+(?P<ref_count>{COUNT})"
)
_TOTALS = re.compile(
    rf"Shared memory totals - Size: (?P<size_mb>{COUNT}) MB, "
    rf"Used: (?P<used_mb>{COUNT}) MB, Available: (?P<available_mb>{COUNT}) MB"
)


def _padded_segment(line: str, ends: tuple[int, ...]) -> re.Match[str] | None:
    # The size column can also contain a flag and a parenthesized size.
    if not (prefix := re.match(r"\S+\s+0x[\da-fA-F]+\b", line)):
        return None
    cells = [""] * len(ends)
    for token in re.finditer(r"\S+(?:\s+\([^)]+\))?", line[prefix.end() :]):
        end = prefix.end() + token.start() + len(token[0].split()[0])
        index = min(range(len(ends)), key=lambda i: abs(ends[i] - end))
        if abs(ends[index] - end) > 2 or cells[index]:
            return None
        cells[index] = token[0]
    if not any(cells):
        return None
    return _ROW.fullmatch(prefix[0] + " " + " ".join(cell or "-" for cell in cells))


def _segment(match: re.Match[str]) -> Segment:
    return cast(
        Segment,
        row_fields(
            match,
            size_kbytes=int,
            parenthesized_size_kbytes=int,
            used_kbytes=int,
            available_kbytes=int,
            ref_count=int,
        ),
    )


@register(OS.CISCO_NXOS, "show processes memory shared")
class ShowProcessesMemorySharedParser(
    BaseParser[
        ShowProcessesMemorySharedResult, "ShowProcessesMemorySharedResultWithNulls"
    ]
):
    """Parse 'show processes memory shared' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowProcessesMemorySharedResult:
        """Parse 'show processes memory shared' output."""
        rows = list(lines(output, "show processes memory shared"))
        if [" ".join(row.split()) for row in rows[:2]] != _HEADERS:
            raise ValueError(f"Expected shared memory columns: {rows[:2]}")
        result: ShowProcessesMemorySharedResult = {"components": {}}
        ends = tuple(m.end() for m in re.finditer(r"\S+", rows[0]))[-4:]
        for line in wrapped(rows[2:], _ROW.pattern):
            if line in _LEGEND:
                continue
            if match := _ROW.fullmatch(line) or _padded_segment(line, ends):
                segments = result["components"].setdefault(match[1], {})
                insert(segments, match[2], _segment(match), line)
            elif total := _TOTALS.fullmatch(line):
                if "totals" in result:
                    raise ValueError(f"Duplicate totals: {line}")
                result["totals"] = cast(
                    Totals,
                    row_fields(total, size_mb=int, used_mb=int, available_mb=int),
                )
            else:
                raise ValueError(f"Invalid shared memory row: {line}")
        if not result["components"]:
            raise ValueError("Missing shared memory segments")
        return result
