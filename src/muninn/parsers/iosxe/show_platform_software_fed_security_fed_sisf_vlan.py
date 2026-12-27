"""Parse IOS-XE FED SISF VLAN diagnostics."""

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
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_sisf_vlan import (
        ShowPlatformSoftwareFedSecurityFedSisfVlanResultWithNulls,
    )


class Vlan(SisfData, total=False):
    """VLAN targeting and SISF diagnostics."""

    target_vlan: bool


class ShowPlatformSoftwareFedSecurityFedSisfVlanResult(TypedDict):
    """SISF state by VLAN."""

    vlans: dict[VlanId, Vlan]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed sisf vlan (?P<vlan>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed sisf vlan <vlan>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedSisfVlanParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedSisfVlanResult,
        "ShowPlatformSoftwareFedSecurityFedSisfVlanResultWithNulls",
    ]
):
    """Parse FED SISF VLAN diagnostics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSecurityFedSisfVlanResult:
        """Read SISF VLAN diagnostics."""
        lines = fed_lines(output)
        result = ShowPlatformSoftwareFedSecurityFedSisfVlanResult(vlans={})
        for _ in table_rows(lines, r"FED SISF VLAN Data\s*:"):
            vlan = lines.expect(r"Vlan\s*=\s*(\d+)")
            data = sisf_fields(lines, {"Target VLAN": "target_vlan"})
            if not data:
                raise ValueError(f"Missing SISF data after {vlan[0]}")
            add(result["vlans"], vlan[1], cast(Vlan, data), vlan[0])
        lines.finish()
        return result
