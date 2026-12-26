"""Kernel memory statistics from NX-OS meminfo."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_internal_kernel_meminfo import (
        ShowSystemInternalKernelMeminfoResultWithNulls,
    )


class ShowSystemInternalKernelMeminfoResult(TypedDict, total=False):
    """Memory sizes in KiB and huge page pool size in pages."""

    mem_total_kb: int
    mem_free_kb: int
    mem_available_kb: int
    buffers_kb: int
    cached_kb: int
    swap_cached_kb: int
    active_kb: int
    inactive_kb: int
    active_anon_kb: int
    inactive_anon_kb: int
    active_file_kb: int
    inactive_file_kb: int
    unevictable_kb: int
    mlocked_kb: int
    swap_total_kb: int
    swap_free_kb: int
    dirty_kb: int
    writeback_kb: int
    anon_pages_kb: int
    mapped_kb: int
    shmem_kb: int
    k_reclaimable_kb: int
    slab_kb: int
    s_reclaimable_kb: int
    s_unreclaim_kb: int
    kernel_stack_kb: int
    page_tables_kb: int
    nfs_unstable_kb: int
    bounce_kb: int
    writeback_tmp_kb: int
    commit_limit_kb: int
    committed_as_kb: int
    vmalloc_total_kb: int
    vmalloc_used_kb: int
    vmalloc_chunk_kb: int
    percpu_kb: int
    hardware_corrupted_kb: int
    huge_pages_total: int
    huge_pages_free: int
    huge_pages_rsvd: int
    huge_pages_surp: int
    huge_page_size_kb: int
    hugetlb_kb: int
    direct_map4k_kb: int
    direct_map2m_kb: int
    direct_map1g_kb: int


_FIELDS = {
    "MemTotal": "mem_total_kb",
    "MemFree": "mem_free_kb",
    "MemAvailable": "mem_available_kb",
    "Buffers": "buffers_kb",
    "Cached": "cached_kb",
    "SwapCached": "swap_cached_kb",
    "Active": "active_kb",
    "Inactive": "inactive_kb",
    "Active(anon)": "active_anon_kb",
    "Inactive(anon)": "inactive_anon_kb",
    "Active(file)": "active_file_kb",
    "Inactive(file)": "inactive_file_kb",
    "Unevictable": "unevictable_kb",
    "Mlocked": "mlocked_kb",
    "SwapTotal": "swap_total_kb",
    "SwapFree": "swap_free_kb",
    "Dirty": "dirty_kb",
    "Writeback": "writeback_kb",
    "AnonPages": "anon_pages_kb",
    "Mapped": "mapped_kb",
    "Shmem": "shmem_kb",
    "KReclaimable": "k_reclaimable_kb",
    "Slab": "slab_kb",
    "SReclaimable": "s_reclaimable_kb",
    "SUnreclaim": "s_unreclaim_kb",
    "KernelStack": "kernel_stack_kb",
    "PageTables": "page_tables_kb",
    "NFS_Unstable": "nfs_unstable_kb",
    "Bounce": "bounce_kb",
    "WritebackTmp": "writeback_tmp_kb",
    "CommitLimit": "commit_limit_kb",
    "Committed_AS": "committed_as_kb",
    "VmallocTotal": "vmalloc_total_kb",
    "VmallocUsed": "vmalloc_used_kb",
    "VmallocChunk": "vmalloc_chunk_kb",
    "Percpu": "percpu_kb",
    "HardwareCorrupted": "hardware_corrupted_kb",
    "HugePages_Total": "huge_pages_total",
    "HugePages_Free": "huge_pages_free",
    "HugePages_Rsvd": "huge_pages_rsvd",
    "HugePages_Surp": "huge_pages_surp",
    "Hugepagesize": "huge_page_size_kb",
    "Hugetlb": "hugetlb_kb",
    "DirectMap4k": "direct_map4k_kb",
    "DirectMap2M": "direct_map2m_kb",
    "DirectMap1G": "direct_map1g_kb",
}


@register(OS.CISCO_NXOS, "show system internal system internal kernel meminfo")
@register(OS.CISCO_NXOS, "show system internal kernel meminfo")
class ShowSystemInternalKernelMeminfoParser(
    BaseParser[
        ShowSystemInternalKernelMeminfoResult,
        "ShowSystemInternalKernelMeminfoResultWithNulls",
    ]
):
    """Parse kernel memory sizes and huge page counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemInternalKernelMeminfoResult:
        """Read memory values without scaling the printed units."""
        result: dict[str, int] = {}
        for row in lines(
            output, "show system internal (?:system internal )?kernel meminfo"
        ):
            match = re.fullmatch(r"([^:]+):\s+(\d+)(?:\s+(kB))?", row)
            # Kernel versions add fields and vary units. Keep the released
            # parser's tolerance for lines outside the supported formats.
            if not match or not (key := _FIELDS.get(match[1])):
                continue
            if key.endswith("_kb") != bool(match[3]):
                continue
            insert(result, key, int(match[2]), row)
        if not result:
            raise ValueError("No kernel memory statistics")
        return cast(ShowSystemInternalKernelMeminfoResult, result)
