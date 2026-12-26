"""Parse Junos 'show services accounting usage' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._service_accounting import read_interfaces
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_services_accounting_usage import (
        ShowServicesAccountingUsageResultWithNulls,
    )


class AccountingUsage(TypedDict):
    """CPU utilization for one accounting interface."""

    uptime_ms: NotRequired[int]
    interrupt_time_microseconds: NotRequired[int]
    load_5s_percent: NotRequired[int]
    load_1m_percent: NotRequired[int]


class ShowServicesAccountingUsageResult(TypedDict):
    """Service accounting usage by interface."""

    interfaces: dict[InterfaceName, AccountingUsage]


_FIELDS = {
    "Uptime": ("uptime_ms", " milliseconds"),
    "Interrupt time": ("interrupt_time_microseconds", " microseconds"),
    "Load (5 second)": ("load_5s_percent", "%"),
    "Load (1 minute)": ("load_1m_percent", "%"),
}


@register(OS.JUNIPER_JUNOS, "show services accounting usage")
class ShowServicesAccountingUsageParser(
    BaseParser[
        ShowServicesAccountingUsageResult, "ShowServicesAccountingUsageResultWithNulls"
    ]
):
    """Parse Junos service accounting usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowServicesAccountingUsageResult:
        """Read the fields reported on each interface."""
        interfaces = read_interfaces(output, cls.command, "CPU utilization", _FIELDS)
        return {"interfaces": cast(dict[str, AccountingUsage], interfaces)}
