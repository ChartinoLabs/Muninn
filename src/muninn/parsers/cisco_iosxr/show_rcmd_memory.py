"""Parse IOS-XR show rcmd memory."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._rcmd import heading

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_memory import ResultWithNulls


Structure = Annotated[str, SchemaDoc("RCMD structure name.")]
Size = Annotated[str, SchemaDoc("EDM allocation size.")]
StringLength = Annotated[str, SchemaDoc("String length.")]


class Allocation(TypedDict, total=False):
    """Allocation counters for a structure."""

    current_count: int
    alloc_fail: int
    alloc_count: int
    free_count: int


class Manager(TypedDict, total=False):
    """Memory manager request counts."""

    total: int
    success: int
    failure: int


class Result(TypedDict):
    """Structure and memory manager statistics."""

    structures: dict[Structure, Allocation]
    edm: NotRequired[dict[Size, Manager]]
    strings: NotRequired[dict[StringLength, Manager]]


def _manager(lines: Lines, name: str, column: str) -> dict[str, Manager]:
    lines.require(f"RCMD {name} memory manager information")
    heading(lines, column + "|Total|Success|Failure")
    entries: dict[str, Manager] = {}
    while row := lines.take(r"(\d+)" + rf"\s*\|\s*{NUMBER}" * 3):
        check_new(entries, row[1], row[0])
        entries[row[1]] = Manager(
            **numbers(total=row[2], success=row[3], failure=row[4])
        )
    if not entries:
        raise ValueError(lines.line or f"Missing {name} counters")
    return entries


@register(OS.CISCO_IOSXR, "show rcmd memory")
class ShowRcmdMemoryParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd memory."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        heading(lines, "Struct. Name.|Curr. Count|Alloc Fail|Alloc Count|Free Count")
        structures: dict[str, Allocation] = {}
        while row := lines.take(r"([^|\s]+)" + rf"\s*\|\s*{NUMBER}" * 4):
            check_new(structures, row[1], row[0])
            structures[row[1]] = Allocation(
                **numbers(
                    current_count=row[2],
                    alloc_fail=row[3],
                    alloc_count=row[4],
                    free_count=row[5],
                )
            )
        if not structures:
            raise ValueError(lines.line or "Missing structure counters")
        result = Result(structures=structures)
        if lines.line.startswith("RCMD EDM "):
            result["edm"] = _manager(lines, "EDM", "Size")
        if lines.line.startswith("RCMD String "):
            result["strings"] = _manager(lines, "String", "Str Len")
        if lines.line:
            raise ValueError(lines.line)
        return result
