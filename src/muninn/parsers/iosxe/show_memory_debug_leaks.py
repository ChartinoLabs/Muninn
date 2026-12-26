"""Parse IOS-XE memory leaks and chunk elements."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder
from ._security import NUMBER, PLACEHOLDER, Lines
from .show_memory import PoolName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_memory_debug_leaks import (
        ShowMemoryDebugLeaksResultWithNulls,
    )

Address = Annotated[str, SchemaDoc("Block or chunk address.")]


class Block(TypedDict):
    """Allocation in a memory pool."""

    size: NotRequired[int]
    pid: NotRequired[int]
    alloc_proc: NotRequired[str]
    name: NotRequired[str]
    alloc_pc: str


class Chunk(TypedDict):
    """Chunk element and its parent allocation."""

    size: NotRequired[int]
    parent: str
    name: NotRequired[str]
    alloc_pc: str


class Pool(TypedDict):
    """Tables reported for a memory pool."""

    blocks: dict[Address, Block]
    chunk_elements: NotRequired[dict[Address, Chunk]]


class ShowMemoryDebugLeaksResult(TypedDict):
    """Leak tables by memory pool."""

    tracekey: NotRequired[str]
    pools: dict[PoolName, Pool]


_HEX = r"[0-9a-fA-F]+"


def _names(text: str, line: str) -> tuple[str, str]:
    # Some captures collapse all column padding. A multiword task then
    # appears twice, once as the allocator and once as the allocation name.
    if match := re.fullmatch(r"(.+?)\s+\1", text):
        return match[1], match[1]
    if match := re.fullmatch(r"(.+?)\s{2,}(.+)", text):
        return match[1], match[2]
    if match := re.fullmatch(rf"({PLACEHOLDER}) (.+)|(.+) ({PLACEHOLDER})", text):
        return match[1] or match[3], match[2] or match[4]
    if text.count(" ") == 1:
        task, name = text.split(" ", 1)
        return task, name
    raise ValueError(f"Ambiguous allocator columns: {line}")


def _pool(lines: Lines) -> Pool:
    heading = lines.expect(r"Address\s+Size\s+PID\s+Alloc-Proc\s+(Name)\s+Alloc_pc")
    pool = Pool(blocks={})
    while lines.rows and not lines.next_line.endswith(" memory"):
        if lines.take("Chunk Elements:"):
            if "chunk_elements" in pool:
                raise ValueError("Repeated Chunk Elements:")
            lines.expect(r"Address\s+Size\s+Parent\s+Name\s+Alloc_pc")
            pool["chunk_elements"] = {}
        elif "chunk_elements" in pool:
            row = lines.expect(
                rf"({_HEX})\s+{NUMBER}\s+({_HEX})\s+(.*?)\s*:({_HEX}\+{_HEX})"
            )
            chunk = Chunk(parent=row[3], alloc_pc=row[5])
            if row[2]:
                chunk["size"] = int(row[2])
            if not is_placeholder(row[4]):
                chunk["name"] = row[4]
            add(pool["chunk_elements"], row[1], chunk, row[0])
        else:
            _block(lines, pool, heading)
    return pool


def _block(lines: Lines, pool: Pool, heading: re.Match[str]) -> None:
    row = lines.expect(rf"({_HEX})\s+{NUMBER}\s+{NUMBER}\s+(.+?)\s+:({_HEX}\+{_HEX})")
    boundary = heading.start(1)
    if (
        "  " in heading[0]
        and row.start(5) > boundary
        and row[0][boundary - 1].isspace()
    ):
        task = row[0][row.start(4) : boundary].strip()
        name = row[0][max(row.start(4), boundary) : row.end(4)].strip()
    else:
        task, name = _names(row[4], row[0])
    block = Block(alloc_pc=row[5])
    if row[2]:
        block["size"] = int(row[2])
    if row[3]:
        block["pid"] = int(row[3])
    if not is_placeholder(task):
        block["alloc_proc"] = task
    if not is_placeholder(name):
        block["name"] = name
    add(pool["blocks"], row[1], block, row[0])


@register(OS.CISCO_IOSXE, "show memory debug leaks")
@register(OS.CISCO_IOSXE, "show memory debug incremental leaks")
@register(OS.CISCO_IOSXE, "show memory debug leaks chunks")
class ShowMemoryDebugLeaksParser(
    BaseParser[ShowMemoryDebugLeaksResult, "ShowMemoryDebugLeaksResultWithNulls"]
):
    """Parse memory leaks and chunk elements."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMemoryDebugLeaksResult:
        """Read memory leaks and chunk elements."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowMemoryDebugLeaksResult(pools={})
        if trace := lines.value(r"Tracekey\s*:\s*(\S+)"):
            result["tracekey"] = trace
        lines.take(r"Adding blocks for GD\.\.\.")
        while lines.rows:
            header = lines.expect(r"(.+?)\s+memory")
            add(result["pools"], header[1], _pool(lines), header[0])
        if not result["pools"]:
            raise ValueError("Missing memory pools")
        return result
