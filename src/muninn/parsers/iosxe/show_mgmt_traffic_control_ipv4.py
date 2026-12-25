"""Parse IOS-XE 'show mgmt-traffic control ipv4' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import cli_lines
from ._security import PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mgmt_traffic_control_ipv4 import (
        ShowMgmtTrafficControlIpv4ResultWithNulls,
    )


class ShowMgmtTrafficControlIpv4Result(TypedDict):
    """Interfaces, protocols, and IPv4 address in the control list."""

    interfaces: list[str]
    protocols: list[str]
    ip_address: NotRequired[str]


@register(OS.CISCO_IOSXE, "show mgmt-traffic control ipv4")
class ShowMgmtTrafficControlIpv4Parser(
    BaseParser[
        ShowMgmtTrafficControlIpv4Result, "ShowMgmtTrafficControlIpv4ResultWithNulls"
    ]
):
    """Read IPv4 management traffic controls."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMgmtTrafficControlIpv4Result:
        """Read IPv4 management traffic controls."""
        lines = Lines("\n".join(cli_lines(output)))
        names = lines.expect(r"Interface List:\s+(.+)")[1].split()
        protocols = lines.expect(r"Protocol List:\s+(.+)")[1].split()
        address = lines.expect(rf"IP Address:\s+({IPV4_ADDRESS}|{PLACEHOLDER})")
        lines.finish()
        result = ShowMgmtTrafficControlIpv4Result(
            interfaces=[
                canonical_interface_name(name, os=OS.CISCO_IOSXE) for name in names
            ],
            protocols=protocols,
        )
        if has_value(address[1]):
            result["ip_address"] = address[1]
        return result
