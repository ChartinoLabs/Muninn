"""Parse Huawei VRP 'display patch-information' output."""

from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._vrp_fields import fields, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_patch_information import (
        DisplayPatchInformationResultWithNulls,
    )


_LABELS = {
    "Patch Package Name": "patch_package_name",
    "Patch Package Version": "patch_package_version",
    "Patch Package State": "patch_package_state",
    "Patch Package Run Time": "patch_package_run_time",
}


class DisplayPatchInformationResult(TypedDict, total=False):
    """Active patch package details."""

    patch_package_name: Required[str]
    patch_package_version: str
    patch_package_state: str
    patch_package_run_time: str


@register(OS.HUAWEI_VRP, "display patch-information")
class DisplayPatchInformationParser(
    BaseParser[DisplayPatchInformationResult, "DisplayPatchInformationResultWithNulls"]
):
    """Parse 'display patch-information'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplayPatchInformationResult:
        """Read the reported patch information data."""
        result = fields(lines(output), _LABELS)

        if "patch_package_name" not in result:
            raise ValueError("Missing display patch-information fields")
        return cast(DisplayPatchInformationResult, result)
