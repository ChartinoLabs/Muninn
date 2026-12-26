"""Parse IOS-XE memory allocation types."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, number_fields
from ._security import NUMBER, Lines
from .show_platform_software_memory import brief_allocation

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_memory_alloc_type import (
        ShowMemoryAllocTypeResultWithNulls,
    )

AllocationType = Annotated[str, SchemaDoc("Printed allocation type or Summary.")]


class Allocation(TypedDict, total=False):
    """Memory usage by allocation type."""

    allocated: int
    requested: int
    overhead: int
    allocations: int
    null_allocations: int
    frees: int


class ShowMemoryAllocTypeResult(TypedDict):
    """Allocation counters by type."""

    types: dict[AllocationType, Allocation]


def _detail(lines: Lines) -> Allocation:
    sizes = lines.expect(
        rf"Allocated:\s*{NUMBER},\s*Requested:\s*{NUMBER},\s*Overhead:\s*{NUMBER}"
    )
    counts = lines.expect(
        rf"Allocations:\s*{NUMBER},\s*Null Allocations:\s*{NUMBER},\s*Frees:\s*{NUMBER}"
    )
    return {
        **number_fields(sizes, "allocated", "requested", "overhead"),
        **number_fields(counts, "allocations", "null_allocations", "frees"),
    }


@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) RP active alloc "
    r"type (?P<alloc_type>\S+)",
    doc_template=(
        "show platform software memory <process> RP active alloc type <alloc-type>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) switch active "
    r"(?P<slot>\S+) alloc type (?P<alloc_type>\S+)",
    doc_template=(
        "show platform software memory <process> switch active <slot> "
        "alloc type <alloc-type>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) RP active alloc "
    r"type (?P<alloc_type>\S+) brief",
    doc_template=(
        "show platform software memory <process> RP active alloc type "
        "<alloc-type> brief"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) switch active "
    r"(?P<slot>\S+) alloc type (?P<alloc_type>\S+) brief",
    doc_template=(
        "show platform software memory <process> switch active <slot> "
        "alloc type <alloc-type> brief"
    ),
)
class ShowMemoryAllocTypeParser(
    BaseParser[ShowMemoryAllocTypeResult, "ShowMemoryAllocTypeResultWithNulls"]
):
    """Parse memory allocation types."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMemoryAllocTypeResult:
        """Read memory allocation types."""
        lines = Lines.from_rows(cli_lines(output))
        brief = lines.take(r"Type\s+Allocated\s+Requested\s+Allocations\s+Frees")
        if brief:
            lines.expect("-+")
        result = ShowMemoryAllocTypeResult(types={})
        while lines.rows:
            if brief:
                row, fields = brief_allocation(lines, brief[0])
                entry = cast(Allocation, fields)
            else:
                row = lines.expect(r"Type:\s*(\S+)")
                entry = _detail(lines)
            add(result["types"], row[1], entry, row[0])
        if not result["types"]:
            raise ValueError("Missing memory types")
        return result
