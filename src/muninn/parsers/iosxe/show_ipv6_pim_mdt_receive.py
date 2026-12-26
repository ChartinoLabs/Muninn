"""Parse IOS-XE IPv6 PIM MDT receive lists."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import fields, rows
from muninn.parsers.iosxe._multicast import CELL
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_pim_mdt_receive import (
        ShowIpv6PimMdtReceiveResultWithNulls,
    )


MdtGroup = Annotated[str, SchemaDoc("MDT-data group address or MDT number.")]


class Timers(TypedDict, total=False):
    """Uptime and expiry of a joined MDT."""

    uptime: str
    expires: str


class ShowIpv6PimMdtReceiveResult(TypedDict):
    """Joined MDT-data entries by VRF, group, and source."""

    vrfs: dict[VrfName, dict[MdtGroup, dict[SourceAddress, Timers]]]


_VRF = re.compile(
    r"Joined MDT-data \[group/mdt number : source\] uptime/expires for VRF: (\S+)"
)
_ROW = re.compile(
    rf"\[({IPV4_ADDRESS}|\d+) : ({IPV4_ADDRESS})\] "
    rf"(?P<uptime>(?i:N/A|not set)|[^/ ]*)/(?P<expires>{CELL}?)"
)


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 pim vrf (?P<vrf>[^\s|]+) mdt receive",
    doc_template="show ipv6 pim vrf <vrf> mdt receive",
)
@register(OS.CISCO_IOSXE, "show ipv6 pim mdt receive")
class ShowIpv6PimMdtReceiveParser(
    BaseParser[ShowIpv6PimMdtReceiveResult, "ShowIpv6PimMdtReceiveResultWithNulls"]
):
    """Parse show ipv6 pim mdt receive."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6PimMdtReceiveResult:
        """Read the joined groups under each printed VRF."""
        vrfs: dict[str, dict[str, dict[str, Timers]]] = {}
        groups = None
        for line in rows(output):
            if match := _VRF.fullmatch(line):
                if match[1] in vrfs:
                    raise ValueError(f"Duplicate MDT receive list: {line}")
                groups = vrfs[match[1]] = {}
            elif groups is not None and (match := _ROW.fullmatch(line)):
                sources = groups.setdefault(match[1], {})
                if match[2] in sources:
                    raise ValueError(f"Duplicate MDT receive entry: {line}")
                sources[match[2]] = cast(Timers, fields(match))
            else:
                raise ValueError(f"Invalid MDT receive row: {line}")
        if not all(vrfs.values()):
            raise ValueError("Missing MDT receive entries")
        return {"vrfs": vrfs}
