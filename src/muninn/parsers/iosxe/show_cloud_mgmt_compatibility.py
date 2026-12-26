"""Parse IOS-XE show cloud-mgmt compatibility output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines, has_value
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cloud_mgmt_compatibility import (
        ShowCloudMgmtCompatibilityResultWithNulls,
    )


class Switch(TypedDict):
    """SKU, bootloader, and optional expansion module checks."""

    sku: str
    sku_status: str
    bootloader_version: NotRequired[str]
    bootloader_status: str
    expansion_module: NotRequired[str]
    expansion_module_status: NotRequired[str]


class ShowCloudMgmtCompatibilityResult(TypedDict):
    """Monitoring, boot mode, and per-switch compatibility."""

    cloud_monitoring: str
    boot_mode: NotRequired[str]
    boot_mode_status: str
    switches: dict[SwitchNumber, Switch]
    compatible_ems: NotRequired[list[str]]


@register(OS.CISCO_IOSXE, "show cloud-mgmt compatibility")
class ShowCloudMgmtCompatibilityParser(
    BaseParser[
        ShowCloudMgmtCompatibilityResult, "ShowCloudMgmtCompatibilityResultWithNulls"
    ]
):
    """Parse show cloud-mgmt compatibility on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowCloudMgmtCompatibilityResult:
        """Read show cloud-mgmt compatibility output."""
        lines = Lines(output, "show cloud-mgmt compatibility")
        monitoring = lines.expect(r"Cloud-Mgmt Cloud Monitoring:\s*(.+)")
        lines.expect("Cloud-Mgmt Cloud Management")
        lines.expect("-+")
        boot = lines.expect(r"Boot Mode\s+(?:(\S+)\s+-\s+)?(.+)")
        result = ShowCloudMgmtCompatibilityResult(
            cloud_monitoring=monitoring[1], boot_mode_status=boot[2], switches={}
        )
        if boot[1] and has_value(boot[1]):
            result["boot_mode"] = boot[1]
        lines.expect(
            r"Switch#\s+SKU - Status\s+Bootloader Version - Status\s+Expansion Modules"
        )
        lines.expect("-+")
        while row := lines.take(
            r"(\d+)\s+(\S+)\s+-\s+(\S+)\s+(\S+)\s+-\s+(\S+)"
            rf"(?:\s+(?:(\S+)\s+-\s+(.+)|{PLACEHOLDER}))?"
        ):
            switch = Switch(
                sku=row[2],
                sku_status=row[3],
                bootloader_status=row[5],
            )
            if has_value(row[4]):
                switch["bootloader_version"] = row[4]
            if row[6] and has_value(row[6]):
                switch["expansion_module"] = row[6]
                switch["expansion_module_status"] = row[7]
            add(result["switches"], row[1], switch, row[0])
        if modules := lines.value(r"Compatible EMs\s*:\s*(.+)"):
            result["compatible_ems"] = modules.split(", ")
        lines.finish()
        if not result["switches"]:
            raise ValueError("Missing switch compatibility rows")
        return result
