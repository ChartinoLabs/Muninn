"""Parse Cisco IOS-XR `show cdp interface`."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_cdp_interface import (
        ShowCdpInterfaceResultWithNulls,
    )


class CdpInterface(TypedDict):
    """Per-port CDP operational state and advertisement settings."""

    state: str
    encapsulation: str
    interval: int
    hold_time: int


class ShowCdpInterfaceResult(TypedDict):
    """CDP ports keyed by canonical local interface."""

    interfaces: dict[InterfaceName, CdpInterface]


@register(
    OS.CISCO_IOSXR,
    r"show cdp interface (?P<interface>(?!.*[|])"
    rf"(?!(?:all|detail|summary|interface) ){INTERFACE_ARGUMENT})",
    doc_template="show cdp interface <interface>",
)
@register(OS.CISCO_IOSXR, "show cdp interface")
class ShowCdpInterfaceParser(
    BaseParser[ShowCdpInterfaceResult, "ShowCdpInterfaceResultWithNulls"]
):
    """Read show cdp interface on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CDP})

    @classmethod
    def parse(cls, output: str) -> ShowCdpInterfaceResult:
        """Extract CDP interface data from the command output."""
        ports: dict[str, CdpInterface] = {}
        for row in re.finditer(
            r"^(\S+) is (.+?)\s+Encapsulation (\S+)\s+"
            r"Sending CDP packets every (\d+) seconds\s+Holdtime is (\d+) seconds",
            output,
            re.M,
        ):
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXR)
            ports[name] = {
                "state": row[2],
                "encapsulation": row[3],
                "interval": int(row[4]),
                "hold_time": int(row[5]),
            }
        if not ports:
            msg = "No CDP interfaces"
            raise ValueError(msg)
        return {"interfaces": ports}
