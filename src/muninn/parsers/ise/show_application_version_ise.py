"""Parse ISE application and patch versions."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_application_version_ise import (
        ShowApplicationVersionIseResultWithNulls,
    )


class ShowApplicationVersionIseResult(TypedDict):
    """Base version and installed patch identifiers."""

    version: str
    patches: NotRequired[list[str]]
    patch_count: int


def parse_application(output: str) -> ShowApplicationVersionIseResult:
    """Read each version under the corresponding ISE or patch heading."""
    version = None
    patches: list[str] = []
    section = ""
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Cisco Identity Services Engine"):
            section = line
        elif match := re.fullmatch(r"Version\s*:\s*(\S+)", line):
            if section == "Cisco Identity Services Engine":
                version = match[1]
            elif section == "Cisco Identity Services Engine Patch":
                patches.append(match[1])
            section = ""
    if not version:
        raise ValueError("Missing ISE application version")
    result = ShowApplicationVersionIseResult(version=version, patch_count=len(patches))
    if patches:
        result["patches"] = patches
    return result


@register(OS.CISCO_ISE, "show application version ise")
class ShowApplicationVersionIseParser(
    BaseParser[
        ShowApplicationVersionIseResult, "ShowApplicationVersionIseResultWithNulls"
    ]
):
    """Read the application section common to both version commands."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowApplicationVersionIseResult:
        """Associate each Version line with its own application heading."""
        return parse_application(output)
