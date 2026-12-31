"""Parse 'show boot' on Cisco AireOS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    lines,
    match,
    settings,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_boot import ShowBootResultWithNulls


class BootImage(TypedDict):
    """Image version and parenthesized boot markers."""

    version: str
    markers: NotRequired[list[str]]


class ShowBootResult(TypedDict, total=False):
    """Primary and backup boot images."""

    primary_boot_image: BootImage
    backup_boot_image: BootImage


def _image(value: str) -> BootImage:
    row = match(r"(\S+)((?:\s+\([^)]+\))*)", value)
    image = BootImage(version=row[1])
    if row[2]:
        image["markers"] = re.findall(r"\(([^)]+)\)", row[2])
    return image


@register(OS.CISCO_AIREOS, "show boot")
class ShowBootParser(BaseParser[ShowBootResult, "ShowBootResultWithNulls"]):
    """Parse 'show boot'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowBootResult:
        """Read the printed version and markers for each image."""
        rows = lines(output)
        if rows[0].strip() == "show boot":
            rows.pop(0)
        images = settings(
            rows,
            {
                "Primary Boot Image": ("primary_boot_image", _image),
                "Backup Boot Image": ("backup_boot_image", _image),
            },
        )
        if not images:
            raise ValueError("Missing boot images")
        return cast(ShowBootResult, images)
