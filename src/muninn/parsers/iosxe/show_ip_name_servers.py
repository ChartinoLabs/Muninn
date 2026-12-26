"""Parse IOS-XE show ip name-servers output."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_name_servers import ShowIpNameServersResultWithNulls


class ShowIpNameServersResult(TypedDict):
    """Name servers in the order shown."""

    name_servers: list[str]


@register(
    OS.CISCO_IOSXE,
    r"show ip name-servers vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip name-servers vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show ip name-servers")
class ShowIpNameServersParser(
    BaseParser[ShowIpNameServersResult, "ShowIpNameServersResultWithNulls"]
):
    """Read IPv4 and IPv6 name servers without changing their spelling."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpNameServersResult:
        """Parse show ip name-servers output."""
        servers = cli_lines(output)
        for line in servers:
            ip_address(line)
        if not servers:
            raise ValueError("Missing IP name servers")
        return ShowIpNameServersResult(name_servers=servers)
