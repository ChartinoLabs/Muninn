"""Parse Huawei VRP 'display startup' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._vrp_fields import fields, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_startup import DisplayStartupResultWithNulls


class MainBoard(TypedDict, total=False):
    """Current and next startup files."""

    startup_system_software: str
    next_startup_system_software: str
    next_startup_backup_system_software: str
    startup_saved_configuration_file: str
    next_startup_saved_configuration_file: str
    startup_license_file: str
    next_startup_license_file: str
    startup_patch_package: str
    next_startup_patch_package: str
    startup_voice_files: str
    next_startup_voice_files: str


class DisplayStartupResult(TypedDict):
    """Startup settings by board."""

    main_board: MainBoard


_LABELS = {
    "Startup system software": "startup_system_software",
    "Next startup system software": "next_startup_system_software",
    "Backup system software for next startup": "next_startup_backup_system_software",
    "Startup saved-configuration file": "startup_saved_configuration_file",
    "Next startup saved-configuration file": "next_startup_saved_configuration_file",
    "Startup license file": "startup_license_file",
    "Next startup license file": "next_startup_license_file",
    "Startup patch package": "startup_patch_package",
    "Next startup patch package": "next_startup_patch_package",
    "Startup voice-files": "startup_voice_files",
    "Next startup voice-files": "next_startup_voice_files",
}
_NOTICE = (
    "Info: The configuration takes effect on the current user terminal interface only."
)


@register(OS.HUAWEI_VRP, "display startup")
class DisplayStartupParser(
    BaseParser[DisplayStartupResult, "DisplayStartupResultWithNulls"]
):
    """Parse 'display startup'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplayStartupResult:
        """Read the reported startup data."""
        rows = lines(output)
        if rows[0] != "MainBoard:":
            raise ValueError(f"Expected MainBoard: {rows[0]}")
        if _NOTICE in rows:
            rows.remove(_NOTICE)
        if len(rows) == 1:
            raise ValueError("Missing startup settings")
        files = fields(rows[1:], _LABELS)
        return {
            "main_board": cast(
                MainBoard, {k: v for k, v in files.items() if v != "null"}
            )
        }
