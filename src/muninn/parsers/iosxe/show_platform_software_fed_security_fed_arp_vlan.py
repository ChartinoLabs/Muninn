"""Parse IOS-XE FED ARP snooping VLAN data."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_access import (
    Acls,
    fed_lines,
    read_acls,
    read_flag,
    table_rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_arp_vlan import (
        ShowPlatformSoftwareFedSecurityFedArpVlanResultWithNulls,
    )


class Vlan(TypedDict, total=False):
    """Switch profile, snooping state and ACLs."""

    punject_switch_profile: bool
    arp_snoop_enable: bool
    acls: Acls


class ShowPlatformSoftwareFedSecurityFedArpVlanResult(TypedDict):
    """ARP snooping by VLAN."""

    vlans: dict[VlanId, Vlan]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed arp vlan (?P<vlan>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed arp vlan <vlan>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed arp-snoop vlan (?P<vlan>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed arp-snoop vlan <vlan>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedArpVlanParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedArpVlanResult,
        "ShowPlatformSoftwareFedSecurityFedArpVlanResultWithNulls",
    ]
):
    """Parse FED ARP snooping VLAN data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ARP, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSecurityFedArpVlanResult:
        """Read ARP snooping VLAN data."""
        lines = fed_lines(output)
        result = ShowPlatformSoftwareFedSecurityFedArpVlanResult(vlans={})
        for _ in table_rows(lines, r"FED ARP SNOOPING VLAN Data\s*:"):
            vlan = lines.expect(r"Vlan\s*=\s*(\d+)")
            entry = Vlan()
            if (profile := read_flag(lines, "Punject Switch Profile")) is not None:
                entry["punject_switch_profile"] = profile
            if (enabled := read_flag(lines, "ARP SNOOP enable")) is not None:
                entry["arp_snoop_enable"] = enabled
            if acls := read_acls(lines):
                entry["acls"] = acls
            if not entry:
                raise ValueError(
                    f"Missing VLAN data after {vlan[0]}: {lines.next_line}"
                )
            add(result["vlans"], vlan[1], entry, vlan[0])
        lines.finish()
        return result
