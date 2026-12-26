"""IOS-XR DHCP interface settings by VRF."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, fields
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_dhcp_interface import ResultWithNulls


class Settings(TypedDict, total=False):
    """Per-interface DHCP configuration."""

    mode: str
    profile_name: str
    lease_limit: int
    srg_role: str
    mac_throttle: str


class Result(TypedDict):
    """Interfaces in each reported VRF."""

    vrfs: dict[VrfName, dict[InterfaceName, Settings]]


_FIELDS = (
    r"Mode:\s*(?P<mode>.*)",
    r"Profile Name:\s*(?P<profile_name>.*)",
    r"Lease Limit:\s*(?P<n_lease_limit>.*)",
    r"Srg Role:\s*(?P<srg_role>.*)",
    r"Mac Throttle:\s*(?P<mac_throttle>.*)",
)


@register(
    OS.CISCO_IOSXR,
    (
        r"show dhcp (?P<ip_type>ipv[46]) (?P<mode>[^\s|]+) interface "
        rf"(?P<interface>{INTERFACE_ARGUMENT})"
    ),
    doc_template="show dhcp <ip-type> <mode> interface <interface>",
)
class ShowDhcpInterfaceParser(BaseParser[Result, "ResultWithNulls"]):
    """Read DHCP interface settings by VRF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result = Result(vrfs={})
        while lines.line:
            m = lines.require(r"Interface:\s+(\S+)")
            name = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
            vrf = lines.require(r"VRF:\s+(\S+)")[1]
            interfaces = result["vrfs"].setdefault(vrf, {})
            check_new(interfaces, name, m[0])
            entry: Settings = {}
            while fields(entry, lines.line, _FIELDS):
                lines.require(".+")
            interfaces[name] = entry
        if not result["vrfs"]:
            raise ValueError("Missing DHCP interface")
        return result
