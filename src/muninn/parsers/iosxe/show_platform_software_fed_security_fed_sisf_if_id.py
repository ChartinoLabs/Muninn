"""Parse IOS-XE FED SISF port diagnostics."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_access import (
    SisfData,
    fed_lines,
    sisf_fields,
    table_rows,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_sisf_if_id import (
        ShowPlatformSoftwareFedSecurityFedSisfIfIdResultWithNulls,
    )


class Port(SisfData, total=False):
    """SISF interface settings, including the EtherChannel membership qualifier."""

    interface_oid: str
    target_port: bool
    interface_local: bool
    interface_local_asic: str
    etherchannel_member: bool
    etherchannel_member_qualifier: str
    interface_active: bool
    etherchannel: bool
    etherchannel_id: str
    reference_count: int


class ShowPlatformSoftwareFedSecurityFedSisfIfIdResult(TypedDict):
    """SISF state by interface."""

    interfaces: dict[InterfaceName, Port]


_LABELS = {
    "Interface name": "interface",
    "Interface OID": "interface_oid",
    "Target Port": "target_port",
    "Interface Local": "interface_local",
    "EtherChannel member": "etherchannel_member",
    "Interface active": "interface_active",
    "EtherChannel": "etherchannel",
    "EtherChannel ID": "etherchannel_id",
    "Reference count": "reference_count",
}


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed sisf if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed sisf if-id <if-id>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedSisfIfIdParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedSisfIfIdResult,
        "ShowPlatformSoftwareFedSecurityFedSisfIfIdResultWithNulls",
    ]
):
    """Parse FED SISF port diagnostics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSecurityFedSisfIfIdResult:
        """Read SISF port diagnostics."""
        lines = fed_lines(output)
        result = ShowPlatformSoftwareFedSecurityFedSisfIfIdResult(interfaces={})
        for _ in table_rows(lines, r"FED SISF PORT Data\s*:"):
            data = sisf_fields(lines, _LABELS)
            name = data.pop("interface", None)
            if not isinstance(name, str):
                raise ValueError(f"Missing SISF interface name: {data}")
            interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            add(result["interfaces"], interface, cast(Port, data), name)
        lines.finish()
        return result
