"""Parse IOS-XE subslot module firmware versions."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, read_fields
from ._security import Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_subslot_module_firmware import (
        ShowPlatformSoftwareSubslotModuleFirmwareResultWithNulls,
    )


WinFarmId = Annotated[str, SchemaDoc("WinFarm number, also printed as WF.")]


class WinFarm(TypedDict, total=False):
    """DPS build and ordered hexadecimal feature words."""

    dps_build: str
    features_set: list[str]


class ShowPlatformSoftwareSubslotModuleFirmwareResult(TypedDict, total=False):
    """Module firmware builds, boot loader properties, and FPGA versions."""

    chip_revision: str
    wddi_build: str
    winfarms: dict[WinFarmId, WinFarm]
    nim_firmware: str
    current_secure_boot_loader: str
    golden_boot_loader_version: str
    upgrade_boot_loader_version: str
    bundled_boot_image_version: str
    upgrade_boot_loader_valid: str
    fpga_active_version: str
    fpga_upgraded_version: str
    fpga_golden_version: str


_VERSIONS = {
    "Current Secure Boot Loader": "current_secure_boot_loader",
    "Golden Boot Loader Version": "golden_boot_loader_version",
    "Upgrade Boot Loader Version": "upgrade_boot_loader_version",
    "Bundled Boot Image Version": "bundled_boot_image_version",
    "Upgrade Boot Loader Valid": "upgrade_boot_loader_valid",
    "FPGA (Active) version": "fpga_active_version",
    "FPGA (Upgraded) version": "fpga_upgraded_version",
    "FPGA (Golden) version": "fpga_golden_version",
}


def _farms(lines: Lines) -> dict[str, WinFarm]:
    farms: dict[str, WinFarm] = {}
    while row := lines.take(r"WinFarm-(\d+):DPS Build:\s*(.+)"):
        farm = WinFarm()
        if has_value(row[2]):
            farm["dps_build"] = row[2]
        add(farms, row[1], farm, row[0])
    while header := lines.take(r"WF-(\d+) features set:"):
        farm = farms.setdefault(header[1], WinFarm())
        if "features_set" in farm:
            raise ValueError(f"Duplicate feature set: {header[0]}")
        words: list[str] = []
        while row := lines.take(r"[\da-fA-F]{8}(?:\s+[\da-fA-F]{8})*"):
            words.extend(row[0].split())
        if not words:
            raise ValueError(f"Missing feature words before: {lines.next_line}")
        farm["features_set"] = words
    return farms


@register(
    OS.CISCO_IOSXE,
    r"show platform software subslot (?P<subslot>\d+(?:/\d+)*) module firmware",
    doc_template="show platform software subslot <subslot> module firmware",
)
class ShowPlatformSoftwareSubslotModuleFirmwareParser(
    BaseParser[
        ShowPlatformSoftwareSubslotModuleFirmwareResult,
        "ShowPlatformSoftwareSubslotModuleFirmwareResultWithNulls",
    ]
):
    """Parse subslot module firmware versions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSubslotModuleFirmwareResult:
        """Read subslot module firmware versions."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowPlatformSoftwareSubslotModuleFirmwareResult()
        if chip := lines.value(r"Chip Revision:\s*(.+)"):
            result["chip_revision"] = chip
        if build := lines.value(r"WDDI Build:\s*(.+)"):
            result["wddi_build"] = build
        if farms := _farms(lines):
            result["winfarms"] = farms
        if lines.take("NIM Firmware:"):
            result["nim_firmware"] = lines.expect(r"Linux version .+")[0]
        versions = read_fields(list(lines.rows), _VERSIONS, set(), strict=True)
        result.update(cast(ShowPlatformSoftwareSubslotModuleFirmwareResult, versions))
        if not result:
            raise ValueError("Missing module firmware details")
        return result
