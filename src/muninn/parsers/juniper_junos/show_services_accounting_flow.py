"""Parse Junos 'show services accounting flow' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._service_accounting import read_interfaces
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_services_accounting_flow import (
        ShowServicesAccountingFlowResultWithNulls,
    )


class AccountingFlow(TypedDict):
    """Flow information for one accounting interface."""

    local_interface_index: NotRequired[int]
    flow_packets: NotRequired[int]
    flow_bytes: NotRequired[int]
    flow_packets_10_second_rate: NotRequired[int]
    flow_bytes_10_second_rate: NotRequired[int]
    active_flows: NotRequired[int]
    total_flows: NotRequired[int]
    flows_exported: NotRequired[int]
    flows_packets_exported: NotRequired[int]
    flows_inactive_timed_out: NotRequired[int]
    flows_active_timed_out: NotRequired[int]


class ShowServicesAccountingFlowResult(TypedDict):
    """Service accounting flow by interface."""

    interfaces: dict[InterfaceName, AccountingFlow]


_FIELDS = {
    "Local interface index": ("local_interface_index", ""),
    "Flow packets": ("flow_packets", ""),
    "Flow bytes": ("flow_bytes", ""),
    "Flow packets 10-second rate": ("flow_packets_10_second_rate", ""),
    "Flow bytes 10-second rate": ("flow_bytes_10_second_rate", ""),
    "Active flows": ("active_flows", ""),
    "Total flows": ("total_flows", ""),
    "Flows exported": ("flows_exported", ""),
    "Flows packets exported": ("flows_packets_exported", ""),
    "Flows inactive timed out": ("flows_inactive_timed_out", ""),
    "Flows active timed out": ("flows_active_timed_out", ""),
}


@register(OS.JUNIPER_JUNOS, "show services accounting flow")
class ShowServicesAccountingFlowParser(
    BaseParser[
        ShowServicesAccountingFlowResult, "ShowServicesAccountingFlowResultWithNulls"
    ]
):
    """Parse Junos service accounting flow."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowServicesAccountingFlowResult:
        """Read the fields reported on each interface."""
        interfaces = read_interfaces(output, cls.command, "Flow information", _FIELDS)
        return {"interfaces": cast(dict[str, AccountingFlow], interfaces)}
