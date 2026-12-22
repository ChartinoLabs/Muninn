"""Parse IOS XR show memory summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_memory_summary import (
        ShowMemorySummaryResultWithNulls,
    )

NodeLocation = Annotated[str, SchemaDoc("Node location.")]


class MemoryPool(TypedDict):
    """Reported size and currently available capacity in megabytes."""

    total_mb: int
    available_mb: int


class Memory(TypedDict, total=False):
    """Memory pools on one node."""

    physical: MemoryPool
    application: MemoryPool
    shared: MemoryPool


@register(OS.CISCO_IOSXR, r"show memory summary")
class ShowMemorySummaryParser(
    BaseParser[dict[NodeLocation, Memory], "ShowMemorySummaryResultWithNulls"]
):
    """Read physical, application and shared pools by node."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> dict[NodeLocation, Memory]:
        """Read physical, application and shared pools by node."""
        result: dict[NodeLocation, Memory] = {}
        node = ""
        for line in output.splitlines():
            if header := re.fullmatch(r"node:\s*(\S+)", line.strip(), re.I):
                node = header[1]
                if node in result:
                    raise ValueError(f"Duplicate node {node}")
                continue
            m = re.fullmatch(
                r"(Physical|Application|Shared) Memory\s*:\s*(\d+)M"
                r"(?: total)?\s+\((\d+)M available\)",
                line.strip(),
                re.I,
            )
            if not node or not m:
                continue
            pools = result.setdefault(node, {})
            pool = MemoryPool(total_mb=int(m[2]), available_mb=int(m[3]))
            match m[1].lower():
                case "physical":
                    pools["physical"] = pool
                case "application":
                    pools["application"] = pool
                case "shared":
                    pools["shared"] = pool
        if not result:
            raise ValueError("No node memory pools")
        return result
