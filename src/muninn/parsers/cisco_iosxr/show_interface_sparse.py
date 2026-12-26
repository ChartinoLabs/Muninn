"""IOS-XR sparse interface details."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, fields
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_interface_sparse import ResultWithNulls


class Interface(TypedDict, total=False):
    """Reported states, addressing, and link parameters."""

    operational_state: str
    admin_state: str
    mac_address: str
    burned_in_address: str
    ipv4_address: str
    max_bandwidth_kbit: int
    effective_bandwidth_kbit: int
    mtu_bytes: int
    duplexity: str
    link_type: str


class Result(TypedDict):
    """Sparse details keyed by interface name."""

    interfaces: dict[InterfaceName, Interface]


_FIELDS = (
    r"Operational state\s*:\s*(?P<operational_state>.*)",
    r"Admin state\s*:\s*(?P<admin_state>.*)",
    r"MAC address\s*:\s*(?P<mac_address>not set|\S*)",
    r"Burned In Address\s*:\s*(?P<burned_in_address>not set|\S*)",
    r"IPv4 Address\s*:\s*(?P<ipv4_address>not set|\S*)",
    r"Max\. Bandwidth \(Kbit\)\s*:\s*(?P<n_max_bandwidth_kbit>.*)",
    r"Effective Bandwidth \(Kbit\)\s*:\s*(?P<n_effective_bandwidth_kbit>.*)",
    r"MTU \(in bytes\)\s*:\s*(?P<n_mtu_bytes>.*)",
    r"Duplexity\s*:\s*(?P<duplexity>.*)",
    r"Link type\s*:\s*(?P<link_type>.*)",
)


@register(OS.CISCO_IOSXR, "show interface sparse")
class ShowInterfaceSparseParser(BaseParser[Result, "ResultWithNulls"]):
    """Read sparse interface details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result = Result(interfaces={})
        while lines.line:
            m = lines.require(r"Interface name\s*:\s+(\S+)")
            name = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
            check_new(result["interfaces"], name, m[0])
            entry: Interface = {}
            while fields(entry, lines.line, _FIELDS):
                lines.require(".+")
            if not entry:
                raise ValueError(lines.line or m[0])
            result["interfaces"][name] = entry
        if not result["interfaces"]:
            raise ValueError("Missing interface details")
        return result
