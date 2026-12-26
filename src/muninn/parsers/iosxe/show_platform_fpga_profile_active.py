"""Parse IOS-XE show platform fpga-profile active output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_fpga_profile_active import (
        ShowPlatformFpgaProfileActiveResultWithNulls,
    )


class ShowPlatformFpgaProfileActiveResult(TypedDict, total=False):
    """FPGA profiles and feature sets before and after reload."""

    active_fpga_profile: str
    active_feature_set: str
    fpga_profile_upon_reload: str
    feature_set_upon_reload: str


_LABELS = {
    "Active FPGA profile": "active_fpga_profile",
    "Active feature set": "active_feature_set",
    "FPGA profile upon reload": "fpga_profile_upon_reload",
    "Feature set upon reload": "feature_set_upon_reload",
}


@register(OS.CISCO_IOSXE, "show platform fpga-profile active")
class ShowPlatformFpgaProfileActiveParser(
    BaseParser[
        ShowPlatformFpgaProfileActiveResult,
        "ShowPlatformFpgaProfileActiveResultWithNulls",
    ]
):
    """Parse show platform fpga-profile active."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformFpgaProfileActiveResult:
        """Extract the reported values."""
        fields = read_fields(cli_lines(output), _LABELS, set(), strict=True)
        if not fields:
            raise ValueError("Missing FPGA profile information")
        return cast(ShowPlatformFpgaProfileActiveResult, fields)
