"""Parse IOS-XE callsite memory counters."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, number_fields
from ._qfp_datapath import count_fields
from ._security import NUMBER, PLACEHOLDER, Lines
from .show_platform_software_memory import brief_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_memory_alloc_callsite import (
        ShowMemoryAllocCallsiteResultWithNulls,
    )

Callsite = Annotated[str, SchemaDoc("Callsite identifier in decimal or hexadecimal.")]
ThreadId = Annotated[str, SchemaDoc("Thread ID.")]


class CallCounts(TypedDict, total=False):
    """Allocation and free counts for one thread."""

    allocs: int
    frees: int
    alloc_bytes: int
    free_bytes: int
    call_diff: int
    byte_diff: int


class ShowMemoryAllocCallsiteResult(TypedDict):
    """Allocation counters for each callsite and thread."""

    tracekey: NotRequired[str]
    callsites: dict[Callsite, dict[ThreadId, CallCounts]]


DIFFERENCE = rf"(?:(-?\d+)|{PLACEHOLDER})"
CALLSITE = r"callsite:\s*([\da-fA-F]+),\s*thread_id:\s*(\d+)"


def _detail(lines: Lines) -> CallCounts:
    counts = lines.expect(
        rf"allocs:\s*{NUMBER},\s*frees:\s*{NUMBER},\s*"
        rf"alloc_bytes:\s*{NUMBER},\s*free_bytes:\s*{NUMBER},\s*"
        rf"call_diff:\s*{DIFFERENCE},\s*byte_diff:\s*{DIFFERENCE}"
    )
    return cast(
        CallCounts,
        number_fields(
            counts,
            "allocs",
            "frees",
            "alloc_bytes",
            "free_bytes",
            "call_diff",
            "byte_diff",
        ),
    )


@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) RP active alloc "
    r"callsite",
    doc_template="show platform software memory <process> RP active alloc callsite",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) switch active "
    r"(?P<slot>\S+) alloc callsite",
    doc_template=(
        "show platform software memory <process> switch active <slot> alloc callsite"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) (?P<hardware>\S+) "
    r"active (?P<slot>\S+) alloc callsite brief",
    doc_template=(
        "show platform software memory <process> <hardware> active <slot> "
        "alloc callsite brief"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) (?P<hardware>\S+) "
    r"(?P<state>\S+) alloc callsite brief",
    doc_template=(
        "show platform software memory <process> <hardware> <state> alloc "
        "callsite brief"
    ),
)
class ShowMemoryAllocCallsiteParser(
    BaseParser[ShowMemoryAllocCallsiteResult, "ShowMemoryAllocCallsiteResultWithNulls"]
):
    """Parse callsite memory counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMemoryAllocCallsiteResult:
        """Read callsite memory counters."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowMemoryAllocCallsiteResult(callsites={})
        if trace := lines.value(r"The current tracekey is\s*:\s*(\S+)"):
            result["tracekey"] = trace
        brief = lines.take(r"callsite\s+thread\s+diff_byte\s+diff_call")
        if brief:
            lines.expect("-+")
        while lines.rows:
            if brief:
                row = brief_row(
                    lines,
                    brief[0],
                    rf"([\da-fA-F]+)\s+(\d+)\s+{DIFFERENCE}\s+{DIFFERENCE}",
                )
                entry = cast(
                    CallCounts, count_fields(row.groups()[2:], "byte_diff", "call_diff")
                )
            else:
                row = lines.expect(CALLSITE)
                entry = _detail(lines)
            add(result["callsites"].setdefault(row[1], {}), row[2], entry, row[0])
        if not result["callsites"]:
            raise ValueError("Missing callsites")
        return result
