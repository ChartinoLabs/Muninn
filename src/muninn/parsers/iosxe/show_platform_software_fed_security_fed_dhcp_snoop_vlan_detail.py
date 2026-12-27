"""Parse IOS-XE FED DHCP snooping VLAN details."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fed_access import (
    HEX,
    Acls,
    AsicId,
    column_rows,
    fed_lines,
    heading,
    read_acls,
    read_flag,
    table_rows,
    values,
)
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_dhcp_snoop_vlan_detail import (  # noqa: E501
        ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanDetailResultWithNulls,
    )


class TrustedPort(TypedDict, total=False):
    """Trusted interface and port-channel identifiers."""

    interface_id: str
    po_id: str


class Vlan(TypedDict, total=False):
    """Snooping, forwarding groups, trusted ports and ACLs."""

    dhcp_snoop_enable: bool
    valid_snooping_di_handle: str
    multicast_group_oids: dict[AsicId, str]
    trusted_ports_multicast_group_gid: str
    punject_switch_profile: bool
    trusted_ports: dict[InterfaceName, TrustedPort]
    acls: Acls


class ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanDetailResult(TypedDict):
    """DHCP snooping details by VLAN."""

    vlans: dict[VlanId, Vlan]


def _ports(lines: Lines) -> dict[str, TrustedPort]:
    if lines.take("No trust ports for this vlan"):
        return {}
    starts = heading(lines, "Trusted Port Interface Id PO ID")
    ports: dict[str, TrustedPort] = {}
    pattern = (
        rf"({INTERFACE_NAME})\s+(?P<interface_id>{HEX}|{PLACEHOLDER})"
        rf"\s+(?P<po_id>{HEX}|{PLACEHOLDER})"
    )
    for row in column_rows(lines, pattern, starts):
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        add(ports, name, cast(TrustedPort, values(row)), row[0])
    return ports


def _vlan(lines: Lines) -> Vlan:
    vlan = Vlan()
    if (enabled := read_flag(lines, "DHCP SNOOP enable")) is not None:
        vlan["dhcp_snoop_enable"] = enabled
    if handle := lines.value(r"Valid Snooping DI handle:\s*(.+)"):
        vlan["valid_snooping_di_handle"] = handle
    if lines.take("Multicast Group ID:"):
        groups: dict[str, str] = {}
        pattern = r"Multicast Group with OID\((\d+)\) on ASIC\((\d+)\)"
        for group in table_rows(lines, pattern):
            add(groups, group[2], group[1], group[0])
        vlan["multicast_group_oids"] = groups
    if gid := lines.value(r"Trusted ports multicast group GID::\s*(.+)"):
        vlan["trusted_ports_multicast_group_gid"] = gid
    if (profile := read_flag(lines, "Punject Switch Profile")) is not None:
        vlan["punject_switch_profile"] = profile
    if lines.next_line.startswith(("Trusted Port", "No trust ports")):
        vlan["trusted_ports"] = _ports(lines)
    if acls := read_acls(lines):
        vlan["acls"] = acls
    if not vlan:
        raise ValueError(f"Missing DHCP snooping data: {lines.next_line}")
    return vlan


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed dhcp-snoop vlan (?P<vlan>[^\s|]+) detail"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "security-fed dhcp-snoop vlan <vlan> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed dhcp vlan (?P<vlan>[^\s|]+) detail"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "security-fed dhcp vlan <vlan> detail"
    ),
)
class ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanDetailParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanDetailResult,
        "ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanDetailResultWithNulls",
    ]
):
    """Parse FED DHCP snooping VLAN details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.DHCP, ParserTag.VLAN}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanDetailResult:
        """Read DHCP snooping VLAN details."""
        lines = fed_lines(output)
        result = ShowPlatformSoftwareFedSecurityFedDhcpSnoopVlanDetailResult(vlans={})
        for _ in table_rows(lines, r"FED DHCP SNOOPING VLAN Data\s*:"):
            vlan = lines.expect(r"Vlan\s*=\s*(\d+)")
            add(result["vlans"], vlan[1], _vlan(lines), vlan[0])
        lines.finish()
        return result
