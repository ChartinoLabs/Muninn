"""Parse Junos 'show services accounting errors' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._service_accounting import read_interfaces
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_services_accounting_errors import (
        ShowServicesAccountingErrorsResultWithNulls,
    )


class AccountingErrors(TypedDict):
    """Error information for one accounting interface."""

    service_sets_dropped: NotRequired[int]
    active_timeout_failures: NotRequired[int]
    export_packet_failures: NotRequired[int]
    flow_creation_failures: NotRequired[int]
    memory_overload: NotRequired[bool]


class ShowServicesAccountingErrorsResult(TypedDict):
    """Service accounting errors by interface."""

    interfaces: dict[InterfaceName, AccountingErrors]


_FIELDS = {
    "Service sets dropped": ("service_sets_dropped", ""),
    "Active timeout failures": ("active_timeout_failures", ""),
    "Export packet failures": ("export_packet_failures", ""),
    "Flow creation failures": ("flow_creation_failures", ""),
    "Memory overload": ("memory_overload", "yes/no"),
}


@register(OS.JUNIPER_JUNOS, "show services accounting errors")
class ShowServicesAccountingErrorsParser(
    BaseParser[
        ShowServicesAccountingErrorsResult,
        "ShowServicesAccountingErrorsResultWithNulls",
    ]
):
    """Parse Junos service accounting errors."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowServicesAccountingErrorsResult:
        """Read the fields reported on each interface."""
        interfaces = read_interfaces(output, cls.command, "Error information", _FIELDS)
        return {"interfaces": cast(dict[str, AccountingErrors], interfaces)}
