"""Parse IOS-XE FED hardware SGACL VLAN mappings."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_access import (
    AsicId,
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
    from muninn.nulls.iosxe.show_platform_hardware_fed_sgacl_table_vlan_mapping import (
        ShowPlatformHardwareFedSgaclTableVlanMappingResultWithNulls,
    )


class Mapping(TypedDict, total=False):
    """VRF mapping state."""

    vrf_mapped: bool


class ShowPlatformHardwareFedSgaclTableVlanMappingResult(TypedDict):
    """Hardware VRF mappings by VLAN and ASIC."""

    vlans: dict[VlanId, dict[AsicId, dict[VrfId, Mapping]]]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform hardware fed (?P<mode>active|standby) "
        r"sgacl table vlan-mapping"
    ),
    doc_template="show platform hardware fed <mode> sgacl table vlan-mapping",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform hardware fed switch (?P<switch>[^\s|]+) "
        r"sgacl table vlan-mapping"
    ),
    doc_template=(
        "show platform hardware fed switch <switch> sgacl table vlan-mapping"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform hardware fed (?P<mode>active|standby) "
        r"sgacl table vlan-mapping (?P<vlan>[^\s|]+)"
    ),
    doc_template="show platform hardware fed <mode> sgacl table vlan-mapping <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform hardware fed switch (?P<switch>[^\s|]+) "
        r"sgacl table vlan-mapping (?P<vlan>[^\s|]+)"
    ),
    doc_template=(
        "show platform hardware fed switch <switch> sgacl table vlan-mapping <vlan>"
    ),
)
class ShowPlatformHardwareFedSgaclTableVlanMappingParser(
    BaseParser[
        ShowPlatformHardwareFedSgaclTableVlanMappingResult,
        "ShowPlatformHardwareFedSgaclTableVlanMappingResultWithNulls",
    ]
):
    """Parse FED hardware SGACL VLAN mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ACL, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedSgaclTableVlanMappingResult:
        """Read hardware SGACL VLAN mappings."""
        lines = fed_lines(output)
        lines.expect("BD-VRF Hardware Mapping Table:")
        starts = heading(lines, "VLAN ASIC HW VRF-ID VRF-Mapped")
        result = ShowPlatformHardwareFedSgaclTableVlanMappingResult(vlans={})
        for row in column_rows(
            lines, rf"(\d+)\s+(\d+)\s+(\d+)\s+(?P<vrf_mapped>{CELL})", starts
        ):
            vrfs = result["vlans"].setdefault(row[1], {}).setdefault(row[2], {})
            add(
                vrfs,
                row[3],
                cast(Mapping, values(row, yes_no_fields=("vrf_mapped",))),
                row[0],
            )
        lines.finish()
        return result
