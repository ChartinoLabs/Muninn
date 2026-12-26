"""Parse IOS-XE memory allocation backtraces."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._security import NUMBER, Lines
from .show_platform_software_memory_alloc_callsite import (
    CALLSITE,
    DIFFERENCE,
    Callsite,
    ThreadId,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_memory_alloc_backtrace import (
        ShowMemoryAllocBacktraceResultWithNulls,
    )


class Backtrace(TypedDict):
    """Ordered frames and counts for one stack."""

    tracekey: str
    frames: list[str]
    allocs: NotRequired[int]
    frees: NotRequired[int]
    call_diff: NotRequired[int]


class ShowMemoryAllocBacktraceResult(TypedDict):
    """Multiple stacks can share a callsite, thread, and tracekey."""

    callsites: dict[Callsite, dict[ThreadId, list[Backtrace]]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) switch active "
    r"(?P<slot>\S+) alloc backtrace",
    doc_template=(
        "show platform software memory <process> switch active <slot> alloc backtrace"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software memory (?P<process>\S+) switch "
    r"(?P<state>\S+) alloc backtrace",
    doc_template=(
        "show platform software memory <process> switch <state> alloc backtrace"
    ),
)
class ShowMemoryAllocBacktraceParser(
    BaseParser[
        ShowMemoryAllocBacktraceResult, "ShowMemoryAllocBacktraceResultWithNulls"
    ]
):
    """Parse memory allocation backtraces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMemoryAllocBacktraceResult:
        """Read memory allocation backtraces."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowMemoryAllocBacktraceResult(callsites={})
        while lines.rows:
            trace = lines.expect(r"backtrace:\s*(\S+)\s+(.+)")
            frames = trace[2].split()
            frame = r"[^:\s]*:[\da-fA-F]+\+[\da-fA-F]+"
            while continuation := lines.take(rf"{frame}(?:\s+{frame})*"):
                frames.extend(continuation[0].split())
            if not all(re.fullmatch(frame, f) for f in frames):
                raise ValueError(f"Invalid backtrace: {trace[0]}")
            row = lines.expect(CALLSITE)
            counts = lines.expect(
                rf"allocs:\s*{NUMBER},\s*frees:\s*{NUMBER},\s*call_diff:\s*{DIFFERENCE}"
            )
            entry = Backtrace(tracekey=trace[1], frames=frames)
            if counts[1]:
                entry["allocs"] = int(counts[1])
            if counts[2]:
                entry["frees"] = int(counts[2])
            if counts[3]:
                entry["call_diff"] = int(counts[3])
            result["callsites"].setdefault(row[1], {}).setdefault(row[2], []).append(
                entry
            )
        if not result["callsites"]:
            raise ValueError("Missing backtraces")
        return result
