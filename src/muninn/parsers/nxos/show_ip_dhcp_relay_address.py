"""Parse 'show ip dhcp relay address' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import lines, placeholder
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_dhcp_relay_address import (
        ShowIpDhcpRelayAddressResultWithNulls,
    )


class RelayInterfaces(TypedDict):
    """Relay addresses in CLI order for each interface."""

    interfaces: dict[InterfaceName, list[str]]


class ShowIpDhcpRelayAddressResult(TypedDict):
    """Rows with a blank VRF column have no VRF key."""

    vrfs: NotRequired[dict[VrfName, RelayInterfaces]]
    interfaces: NotRequired[dict[InterfaceName, list[str]]]


_ROW = re.compile(rf"({INTERFACE_NAME})\s+({IPV4_ADDRESS})(?:\s+(\S+))?")


@register(OS.CISCO_NXOS, "show ip dhcp relay address")
class ShowIpDhcpRelayAddressParser(
    BaseParser[ShowIpDhcpRelayAddressResult, "ShowIpDhcpRelayAddressResultWithNulls"]
):
    """Group DHCP relay addresses by printed VRF and interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.DHCP, ParserTag.INTERFACES, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpRelayAddressResult:
        """Parse 'show ip dhcp relay address' output."""
        result = ShowIpDhcpRelayAddressResult()
        rows = lines(output, "show ip dhcp relay address")
        for line in rows:
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line) or re.fullmatch(
                r"Interface\s+Relay Address\s+VRF Name", line
            ):
                continue
            if re.fullmatch(INTERFACE_NAME, line):
                line += " " + next(rows, "")
            if not (match := _ROW.fullmatch(line)):
                raise ValueError(f"Invalid DHCP relay row: {line}")
            name = canonical_interface_name(match[1], os=OS.CISCO_NXOS)
            if match[3] and not placeholder(match[3]):
                vrfs = result.setdefault("vrfs", {})
                interfaces = vrfs.setdefault(match[3], RelayInterfaces(interfaces={}))[
                    "interfaces"
                ]
            else:
                interfaces = result.setdefault("interfaces", {})
            addresses = interfaces.setdefault(name, [])
            if match[2] in addresses:
                raise ValueError(f"Duplicate DHCP relay address: {line}")
            addresses.append(match[2])
        if not result:
            raise ValueError("No relay addresses")
        return result
