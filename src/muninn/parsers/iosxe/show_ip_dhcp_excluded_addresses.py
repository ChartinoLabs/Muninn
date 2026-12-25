"""Parse IOS-XE show ip dhcp excluded-addresses output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import check_new, cli_lines, count, missing
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_excluded_addresses import (
        ShowIpDhcpExcludedAddressesResultWithNulls,
    )

FirstAddress = Annotated[str, SchemaDoc("Start IP of an excluded range.")]
LastAddress = Annotated[str, SchemaDoc("End IP of an excluded range.")]


class ExcludedRange(TypedDict):
    """Reported number of addresses in the range."""

    number_of_ips: NotRequired[int]


Ranges = dict[FirstAddress, dict[LastAddress, ExcludedRange]]


class ShowIpDhcpExcludedAddressesResult(TypedDict):
    """Excluded ranges with blank VRFs separate from named VRFs."""

    ranges: NotRequired[Ranges]
    vrfs: NotRequired[dict[VrfName, Ranges]]


_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})(?:\s+(not set|\S+)(?:\s+(not set|\S+))?)?",
    re.IGNORECASE,
)


@register(
    OS.CISCO_IOSXE,
    r"show ip dhcp excluded-addresses vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip dhcp excluded-addresses vrf <vrf>",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip dhcp excluded-addresses pool (?P<pool>[^\s|]+)",
    doc_template="show ip dhcp excluded-addresses pool <pool>",
)
@register(OS.CISCO_IOSXE, "show ip dhcp excluded-addresses all")
class ShowIpDhcpExcludedAddressesParser(
    BaseParser[
        ShowIpDhcpExcludedAddressesResult, "ShowIpDhcpExcludedAddressesResultWithNulls"
    ]
):
    """Parse all, VRF, and pool forms of show ip dhcp excluded-addresses."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpExcludedAddressesResult:
        """Collect the printed range counts by start and end IP."""
        result = ShowIpDhcpExcludedAddressesResult()
        vrf_column = None
        for raw in cli_lines(
            output, r"show ip dhcp excluded-addresses (?:all|(?:vrf|pool) [^\s|]+)"
        ):
            line = raw.expandtabs().strip()
            normalized = " ".join(line.split())
            if not line.strip("=") or normalized == "Exclude Address list :":
                continue
            if normalized == "Start IP End IP Number of IP's VRF":
                vrf_column = line.index("VRF")
                continue
            row = _ROW.fullmatch(line)
            if not row:
                raise ValueError(f"Invalid excluded address range: {line}")
            first, last, value, vrf = row.groups("")
            if vrf_column is not None and row.start(3) >= vrf_column and not vrf:
                value, vrf = "", value
            if vrf and not missing(vrf):
                ranges = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                ranges = result.setdefault("ranges", {})
            ends = ranges.setdefault(first, {})
            check_new(ends, last, line)
            entry = ExcludedRange()
            if (number := count(value, line)) is not None:
                entry["number_of_ips"] = number
            ends[last] = entry
        if not result:
            raise ValueError("Missing excluded address ranges")
        return result
