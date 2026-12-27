"""Parse 'system resource print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._print_rows import labeled_entry

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.system_resource_print import (
        SystemResourcePrintResultWithNulls,
    )


class SystemResourcePrintResult(TypedDict):
    """System resources with printed units and storage write counters."""

    uptime: str
    version: str
    build_time: str
    factory_software: NotRequired[str]
    free_memory: str
    total_memory: str
    cpu: str
    cpu_count: NotRequired[int]
    cpu_frequency: NotRequired[str]
    cpu_load: str
    free_hdd_space: str
    total_hdd_space: str
    write_sect_since_reboot: NotRequired[int]
    write_sect_total: NotRequired[int]
    bad_blocks: NotRequired[str]
    architecture_name: str
    board_name: str
    platform: str


@register(OS.MIKROTIK_ROUTEROS, "system resource print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "system resource print")
class SystemResourcePrintParser(
    BaseParser[SystemResourcePrintResult, "SystemResourcePrintResultWithNulls"]
):
    """Read resource usage and RouterOS version information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> SystemResourcePrintResult:
        """Parse 'system resource print' output."""
        return labeled_entry(output, SystemResourcePrintResult)
