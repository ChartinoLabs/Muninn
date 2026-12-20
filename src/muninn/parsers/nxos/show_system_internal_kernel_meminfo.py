"""Kernel capacity and limits from NX-OS meminfo."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_internal_kernel_meminfo import (
        ShowSystemInternalKernelMeminfoResultWithNulls,
    )


class ShowSystemInternalKernelMeminfoResult(TypedDict, total=False):
    """Memory sizes in KiB and huge page pool size in pages."""

    mem_total_kb: int
    swap_total_kb: int
    commit_limit_kb: int
    vmalloc_total_kb: int
    huge_pages_total: int
    huge_page_size_kb: int


@register(OS.CISCO_NXOS, "show system internal kernel meminfo")
class ShowSystemInternalKernelMeminfoParser(
    BaseParser[
        ShowSystemInternalKernelMeminfoResult,
        "ShowSystemInternalKernelMeminfoResultWithNulls",
    ]
):
    """Extract kernel capacities without instantaneous utilization."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemInternalKernelMeminfoResult:
        """Read the scalar kernel properties that have fixed units."""
        result: ShowSystemInternalKernelMeminfoResult = {}
        for field, value in re.findall(r"(?m)^(\w+):[ \t]+(\d+) kB[ \t]*$", output):
            match field:
                case "MemTotal":
                    result["mem_total_kb"] = int(value)
                case "SwapTotal":
                    result["swap_total_kb"] = int(value)
                case "CommitLimit":
                    result["commit_limit_kb"] = int(value)
                case "VmallocTotal":
                    result["vmalloc_total_kb"] = int(value)
                case "Hugepagesize":
                    result["huge_page_size_kb"] = int(value)
        if pages := re.search(r"(?m)^HugePages_Total:[ \t]+(\d+)[ \t]*$", output):
            result["huge_pages_total"] = int(pages[1])
        if not result:
            raise ValueError("No kernel memory capacities")
        return result
