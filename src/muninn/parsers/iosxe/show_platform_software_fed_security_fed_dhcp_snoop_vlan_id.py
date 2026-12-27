"""Parse IOS-XE FED DHCP snooping trust modes."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_access import fed_lines, heading, table_rows
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_dhcp_snoop_vlan_id import (  # noqa: E501
        ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanIdResultWithNulls,
    )


class TrustedPort(TypedDict, total=False):
    """Port trust setting."""

    trust_mode: str


class ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanIdResult(TypedDict):
    """VLAN state when printed and trust mode by port."""

    vlan: NotRequired[int]
    dhcp_snooping: NotRequired[str]
    snooping_di_handle: NotRequired[str]
    trusted_ports: NotRequired[dict[InterfaceName, TrustedPort]]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed dhcp-snoop vlan vlan-id (?P<vlan_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "security-fed dhcp-snoop vlan vlan-id <vlan-id>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanIdParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanIdResult,
        "ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanIdResultWithNulls",
    ]
):
    """Parse FED DHCP snooping trust modes."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.DHCP, ParserTag.VLAN}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanIdResult:
        """Read DHCP snooping trust modes."""
        lines = fed_lines(output)
        lines.expect("Platform Security DHCP Snooping Vlan Information")
        result = ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanIdResult()
        if state := lines.take(rf"DHCP Snooping (.+?) on vlan:\s*({NUMBER})"):
            if not is_placeholder(state[2]):
                result["vlan"] = int(state[2])
            if not is_placeholder(state[1]):
                result["dhcp_snooping"] = state[1]
        handle = lines.value(
            r"(?:Valid Snooping DI handle:|Value of Snooping DI handle is::)\s*(.+)"
        )
        if handle:
            result["snooping_di_handle"] = handle
        if lines.take("No trust ports for this vlan"):
            result["trusted_ports"] = {}
        elif lines.rows:
            heading(lines, "Port Trust Mode")
            result["trusted_ports"] = {}
            for row in table_rows(lines, rf"({INTERFACE_NAME})(?:\s+(.+))?"):
                name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
                port = TrustedPort()
                if row[2] and not is_placeholder(row[2]):
                    port["trust_mode"] = row[2]
                add(result["trusted_ports"], name, port, row[0])
        lines.finish()
        if not result:
            raise ValueError("Missing DHCP snooping data")
        return result
