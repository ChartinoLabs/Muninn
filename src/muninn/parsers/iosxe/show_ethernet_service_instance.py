"""Parse IOS-XE show ethernet service instance."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._etherchannel import VALUE
from ._fields import add, cli_lines
from ._lag import columns, interface
from ._mpls import PLACEHOLDER
from ._service_instance import InstanceId
from ._switching_ports import port_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ethernet_service_instance import (
        ShowEthernetServiceInstanceResultWithNulls,
    )


class ServiceInstance(TypedDict, total=False):
    """Service instance type and operational state."""

    type: str
    state: str
    ce_vlans: str


class ShowEthernetServiceInstanceResult(TypedDict):
    """Ethernet service instances by interface and ID."""

    interfaces: dict[InterfaceName, dict[InstanceId, ServiceInstance]]


_ROW = re.compile(
    rf"(\d+)\s+{VALUE}\s+({INTERFACE_NAME})\s+"
    rf"(\S+(?: \S+)*?)\s+(\d+(?:[,-]\d+)*|{PLACEHOLDER})"
)


@register(OS.CISCO_IOSXE, "show ethernet service instance")
class ShowEthernetServiceInstanceParser(
    BaseParser[
        ShowEthernetServiceInstanceResult, "ShowEthernetServiceInstanceResultWithNulls"
    ]
):
    """Parse show ethernet service instance."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEthernetServiceInstanceResult:
        """Keep instance IDs separate on each interface."""
        interfaces: dict[str, dict[str, ServiceInstance]] = {}
        header = ("Id", "Type", "Interface", "State", "CE-Vlans")
        for row in port_rows(cli_lines(output, aligned=True), header, _ROW):
            instances = interfaces.setdefault(interface(row[3]), {})
            fields = columns(
                row[0],
                [row[2], row[4], row[5]],
                {"type": str, "state": str, "ce_vlans": str},
            )
            add(instances, row[1], cast(ServiceInstance, fields), row[0])
        if not interfaces:
            raise ValueError("Missing service instances")
        return {"interfaces": interfaces}
