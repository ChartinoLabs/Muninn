"""Parse IOS-XE show ethernet service instance stats."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._l2vpn import insert, interface
from ._mpls import NUMBER
from ._service_instance import InstanceId, Statistics, service_lines, statistics

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ethernet_service_instance_stats import (
        ShowEthernetServiceInstanceStatsResultWithNulls,
    )


class ShowEthernetServiceInstanceStatsResult(TypedDict):
    """System maximum and counters by interface and instance ID."""

    system_maximum_service_instances: NotRequired[int]
    interfaces: NotRequired[dict[InterfaceName, dict[InstanceId, Statistics]]]


@register(
    OS.CISCO_IOSXE,
    r"show ethernet service instance interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) stats",
    doc_template="show ethernet service instance interface <interface> stats",
)
@register(OS.CISCO_IOSXE, "show ethernet service instance stats")
class ShowEthernetServiceInstanceStatsParser(
    BaseParser[
        ShowEthernetServiceInstanceStatsResult,
        "ShowEthernetServiceInstanceStatsResultWithNulls",
    ]
):
    """Parse show ethernet service instance stats."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEthernetServiceInstanceStatsResult:
        """Read show ethernet service instance stats output."""
        lines = service_lines(output)
        result = ShowEthernetServiceInstanceStatsResult()
        if (
            row := lines.accept(
                rf"System maximum number of service instances: {NUMBER}"
            )
        ) and row[1]:
            result["system_maximum_service_instances"] = int(row[1])
        while lines.line:
            row = lines.take(rf"Service Instance (\d+), Interface ({INTERFACE_NAME})")
            instances = result.setdefault("interfaces", {}).setdefault(
                interface(row[2]), {}
            )
            insert(instances, row[1], statistics(lines), row[0])
        if not result:
            raise ValueError("No service instance statistics")
        return result
