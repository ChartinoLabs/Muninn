"""Parse Junos 'show services accounting memory' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._service_accounting import read_interfaces
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_services_accounting_memory import (
        ShowServicesAccountingMemoryResultWithNulls,
    )


class AccountingMemory(TypedDict):
    """Memory utilization for one accounting interface."""

    allocation_count: NotRequired[int]
    free_count: NotRequired[int]
    allocations_per_second: NotRequired[int]
    frees_per_second: NotRequired[int]
    total_memory_used_bytes: NotRequired[int]
    total_memory_free_bytes: NotRequired[int]
    memory_used_by_jflow_v9_bytes: NotRequired[int]


class ShowServicesAccountingMemoryResult(TypedDict):
    """Service accounting memory by interface."""

    interfaces: dict[InterfaceName, AccountingMemory]


_FIELDS = {
    "Allocation count": ("allocation_count", ""),
    "Free count": ("free_count", ""),
    "Allocations per second": ("allocations_per_second", ""),
    "Frees per second": ("frees_per_second", ""),
    "Total memory used (in bytes)": ("total_memory_used_bytes", ""),
    "Total memory free (in bytes)": ("total_memory_free_bytes", ""),
    "Memory used by Jflow-v9 (in bytes)": ("memory_used_by_jflow_v9_bytes", ""),
}


@register(OS.JUNIPER_JUNOS, "show services accounting memory")
class ShowServicesAccountingMemoryParser(
    BaseParser[
        ShowServicesAccountingMemoryResult,
        "ShowServicesAccountingMemoryResultWithNulls",
    ]
):
    """Parse Junos service accounting memory."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowServicesAccountingMemoryResult:
        """Read the fields reported on each interface."""
        interfaces = read_interfaces(output, cls.command, "Memory utilization", _FIELDS)
        return {"interfaces": cast(dict[str, AccountingMemory], interfaces)}
