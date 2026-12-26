"""IOS-XR virtual IPv4 address status and timestamps."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ipv4_virtual_address_status import (
        ResultWithNulls,
    )

from ._cli_lines import fields


class Status(TypedDict, total=False):
    """Active interface and event timestamps as printed."""

    active_interface_name: str
    active_interface_mac_address: str
    vrf_node_create_timestamp: str
    arp_add_timestamp: str
    rib_add_timestamp: str
    snmac_add_timestamp: str


class Result(TypedDict):
    """Virtual addresses by VRF."""

    vrfs: dict[VrfName, dict[Prefix, Status]]


_FIELDS = (
    r"Active Interface Name:\s*(?P<active_interface_name>.*)",
    r"Active Interface MAC Address:\s*(?P<active_interface_mac_address>.*)",
    r"VRF Node Create Timestamp\s*:\s*(?P<vrf_node_create_timestamp>.*)",
    r"ARP Add Timestamp\s*:\s*(?P<arp_add_timestamp>.*)",
    r"RIB Add Timestamp\s*:\s*(?P<rib_add_timestamp>.*)",
    r"SNMAC Add Timestamp\s*:\s*(?P<snmac_add_timestamp>.*)",
)


@register(OS.CISCO_IOSXR, "show ipv4 virtual address status")
class ShowIpv4VirtualAddressStatusParser(BaseParser[Result, "ResultWithNulls"]):
    """Read virtual IPv4 address status and timestamps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result = Result(vrfs={})
        while lines.line:
            vrf = lines.require(r"VRF Name:\s+(\S+)")[1]
            addresses = result["vrfs"].setdefault(vrf, {})
            m = lines.require(rf"Virtual IP:\s+({IPV4_PREFIX})")
            check_new(addresses, m[1], m[0])
            status: Status = {}
            while fields(status, lines.line, _FIELDS):
                lines.require(".+")
            if "active_interface_name" in status:
                status["active_interface_name"] = canonical_interface_name(
                    status["active_interface_name"], os=OS.CISCO_IOSXR
                )
            addresses[m[1]] = status
        if not result["vrfs"]:
            raise ValueError("Missing virtual IP")
        return result
