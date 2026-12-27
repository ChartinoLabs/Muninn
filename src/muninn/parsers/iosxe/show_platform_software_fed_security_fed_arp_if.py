"""Parse IOS-XE FED ARP snooping port data."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_access import (
    Acls,
    access_fields,
    fed_lines,
    read_acls,
    table_rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_arp_if import (
        ShowPlatformSoftwareFedSecurityFedArpIfResultWithNulls,
    )


class Port(TypedDict):
    """ARP snooping settings and optional ACL programming."""

    if_id: NotRequired[str]
    arp_snoop_enable: NotRequired[bool]
    punject_port_profile: NotRequired[bool]
    etherchannel_member: NotRequired[bool]
    etherchannel: NotRequired[bool]
    etherchannel_if_id: NotRequired[str]
    ref_cnt: NotRequired[int]
    acls: NotRequired[Acls]


class ShowPlatformSoftwareFedSecurityFedArpIfResult(TypedDict):
    """ARP snooping by port."""

    interfaces: dict[InterfaceName, Port]


_LABELS = {
    "ARP SNOOP enable": "arp_snoop_enable",
    "Punject Port Profile": "punject_port_profile",
    "EtherChannel member": "etherchannel_member",
    "EtherChannel": "etherchannel",
    "EtherChannel if_id": "etherchannel_if_id",
    "ref_cnt": "ref_cnt",
}


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed arp if (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed arp if <if-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed arp-snoop if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "security-fed arp-snoop if-id <if-id>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedArpIfParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedArpIfResult,
        "ShowPlatformSoftwareFedSecurityFedArpIfResultWithNulls",
    ]
):
    """Parse FED ARP snooping port data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ARP, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSecurityFedArpIfResult:
        """Read ARP snooping port data."""
        lines = fed_lines(output)
        result = ShowPlatformSoftwareFedSecurityFedArpIfResult(interfaces={})
        for header in table_rows(lines, r"FED ARP SNOOPING PORT Data\s*:"):
            if_id = lines.value(rf"if_id\s*=\s*({NUMBER})")
            name = lines.expect(r"if_name\s*=\s*(\S+)")[1]
            rows = []
            while field := lines.take(r"(?!FED ARP SNOOPING PORT Data)[^:=]+[:=].*"):
                rows.append(field[0])
            fields = access_fields(
                rows,
                _LABELS,
                {"ref_cnt"},
                flags=(
                    "arp_snoop_enable",
                    "punject_port_profile",
                    "etherchannel_member",
                    "etherchannel",
                ),
            )
            entry = cast(Port, fields)
            if if_id:
                entry["if_id"] = if_id
            if acls := read_acls(lines):
                entry["acls"] = acls
            add(
                result["interfaces"],
                canonical_interface_name(name, os=OS.CISCO_IOSXE),
                entry,
                f"{header[0]} {name}",
            )
        lines.finish()
        return result
