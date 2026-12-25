"""Parse IOS-XE show ip arp inspection interfaces <interface>."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._etherchannel import VALUE
from ._fields import cli_lines
from ._lag import columns
from ._switching import interface_key
from ._switching_ports import PORT_ARGUMENT, port_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_arp_inspection_interfaces import (
        ShowIpArpInspectionInterfacesResultWithNulls,
    )


class InspectionInterface(TypedDict, total=False):
    """Dynamic ARP inspection settings for a port."""

    trust_state: str
    rate_pps: int | str
    burst_interval: int


class ShowIpArpInspectionInterfacesResult(TypedDict):
    """Trust and rate limits by interface."""

    interfaces: dict[InterfaceName, InspectionInterface]


_ROW = re.compile(rf"({INTERFACE_NAME})\s+{VALUE}\s+{VALUE}\s+{VALUE}")


def _rate(value: str) -> int | str:
    return int(value) if value.isdecimal() else value


@register(
    OS.CISCO_IOSXE,
    rf"show ip arp inspection interfaces (?P<interface>{PORT_ARGUMENT})",
    doc_template="show ip arp inspection interfaces <interface>",
)
class ShowIpArpInspectionInterfacesParser(
    BaseParser[
        ShowIpArpInspectionInterfacesResult,
        "ShowIpArpInspectionInterfacesResultWithNulls",
    ]
):
    """Parse show ip arp inspection interfaces <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ARP, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpArpInspectionInterfacesResult:
        """Read inspection settings for each printed port."""
        interfaces: dict[str, InspectionInterface] = {}
        header = ("Interface", "Trust State", "Rate (pps)", "Burst Interval")
        for row in port_rows(cli_lines(output, aligned=True), header, _ROW):
            fields = columns(
                row[0],
                list(row.groups()[1:]),
                {"trust_state": str, "rate_pps": _rate, "burst_interval": int},
            )
            interfaces[interface_key(row, interfaces)] = cast(
                InspectionInterface, fields
            )
        if not interfaces:
            raise ValueError("Missing ARP inspection interfaces")
        return {"interfaces": interfaces}
