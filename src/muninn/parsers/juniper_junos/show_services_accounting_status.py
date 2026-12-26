"""Parse Junos 'show services accounting status' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._service_accounting import read_interfaces
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_services_accounting_status import (
        ShowServicesAccountingStatusResultWithNulls,
    )


class AccountingStatus(TypedDict):
    """Export and configuration status for one accounting interface."""

    export_format: NotRequired[int]
    route_record_count: NotRequired[int]
    ifl_to_snmp_index_count: NotRequired[int]
    as_count: NotRequired[int]
    configuration_set: NotRequired[bool]
    route_record_set: NotRequired[bool]
    ifl_snmp_map_set: NotRequired[bool]


class ShowServicesAccountingStatusResult(TypedDict):
    """Service accounting status by interface."""

    interfaces: dict[InterfaceName, AccountingStatus]


_FIELDS = {
    "Export format": ("export_format", ""),
    "Route record count": ("route_record_count", ""),
    "IFL to SNMP index count": ("ifl_to_snmp_index_count", ""),
    "AS count": ("as_count", ""),
    "Configuration set": ("configuration_set", "yes/no"),
    "Route record set": ("route_record_set", "yes/no"),
    "IFL SNMP map set": ("ifl_snmp_map_set", "yes/no"),
}


@register(OS.JUNIPER_JUNOS, "show services accounting status")
class ShowServicesAccountingStatusParser(
    BaseParser[
        ShowServicesAccountingStatusResult,
        "ShowServicesAccountingStatusResultWithNulls",
    ]
):
    """Parse Junos service accounting status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowServicesAccountingStatusResult:
        """Read the fields reported on each interface."""
        interfaces = read_interfaces(output, cls.command, "", _FIELDS)
        return {"interfaces": cast(dict[str, AccountingStatus], interfaces)}
