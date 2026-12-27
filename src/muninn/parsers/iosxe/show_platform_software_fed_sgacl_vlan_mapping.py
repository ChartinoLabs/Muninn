"""Parse IOS-XE FED SGACL bridge domain and VLAN mappings."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fed_access import (
    HEX,
    VrfId,
    column_rows,
    fed_lines,
    heading,
    values,
)
from muninn.parsers.iosxe._fields import CELL, add
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_sgacl_vlan_mapping import (
        ShowPlatformSoftwareFedSgaclVlanMappingResultWithNulls,
    )


class Mapping(TypedDict, total=False):
    """SVI and VRF mapping state."""

    svi_if_id: str
    vrf_mapped: bool


class ShowPlatformSoftwareFedSgaclVlanMappingResult(TypedDict):
    """SVI mappings by VLAN and VRF."""

    vlans: dict[VlanId, dict[VrfId, Mapping]]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"sgacl bd-mapping"
    ),
    doc_template="show platform software fed <mode> sgacl bd-mapping",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"sgacl bd-mapping"
    ),
    doc_template="show platform software fed switch <switch> sgacl bd-mapping",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"sgacl bd-mapping (?P<vlan>[^\s|]+)"
    ),
    doc_template="show platform software fed <mode> sgacl bd-mapping <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"sgacl bd-mapping (?P<vlan>[^\s|]+)"
    ),
    doc_template=("show platform software fed switch <switch> sgacl bd-mapping <vlan>"),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"sgacl vlan-mapping"
    ),
    doc_template="show platform software fed <mode> sgacl vlan-mapping",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"sgacl vlan-mapping"
    ),
    doc_template="show platform software fed switch <switch> sgacl vlan-mapping",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"sgacl vlan-mapping (?P<vlan>[^\s|]+)"
    ),
    doc_template="show platform software fed <mode> sgacl vlan-mapping <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"sgacl vlan-mapping (?P<vlan>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> sgacl vlan-mapping <vlan>"
    ),
)
class ShowPlatformSoftwareFedSgaclVlanMappingParser(
    BaseParser[
        ShowPlatformSoftwareFedSgaclVlanMappingResult,
        "ShowPlatformSoftwareFedSgaclVlanMappingResultWithNulls",
    ]
):
    """Parse FED SGACL bridge domain and VLAN mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ACL, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSgaclVlanMappingResult:
        """Read SGACL bridge domain and VLAN mappings."""
        lines = fed_lines(output)
        lines.expect("BD-VRF Mapping Table:")
        starts = heading(lines, "VLAN SVI IF-ID VRF-ID VRF-Mapped")
        result = ShowPlatformSoftwareFedSgaclVlanMappingResult(vlans={})
        pattern = (
            rf"(\d+)\s+(?P<svi_if_id>{HEX}|{PLACEHOLDER})"
            rf"\s+(\d+)\s+(?P<vrf_mapped>{CELL})"
        )
        for row in column_rows(lines, pattern, starts):
            vrfs = result["vlans"].setdefault(row[1], {})
            add(
                vrfs,
                row[3],
                cast(Mapping, values(row, yes_no_fields=("vrf_mapped",))),
                row[0],
            )
        lines.finish()
        return result
