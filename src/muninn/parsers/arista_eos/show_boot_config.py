"""Parser for 'show boot-config' on Arista EOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, labeled_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_boot_config import ShowBootConfigResultWithNulls


class ShowBootConfigResult(TypedDict):
    """Boot image and configured console and Aboot settings."""

    software_image: str
    console_speed: NotRequired[int]
    aboot_password_encrypted: NotRequired[str]


@register(OS.ARISTA_EOS, "show boot-config")
class ShowBootConfigParser(
    BaseParser[ShowBootConfigResult, "ShowBootConfigResultWithNulls"]
):
    """Parse EOS boot configuration."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowBootConfigResult:
        """Read the image path and any configured settings."""
        fields = labeled_fields(
            (line.strip() for line in cli_lines(output, cls.command)),
            {"Software image", "Console speed", "Aboot password (encrypted)"},
        )
        if "Software image" not in fields:
            raise ValueError("Missing software image")
        result = ShowBootConfigResult(software_image=fields["Software image"])
        if speed := fields.get("Console speed"):
            if not speed.isdecimal():
                raise ValueError(f"Invalid Console speed: {speed}")
            result["console_speed"] = int(speed)
        if password := fields.get("Aboot password (encrypted)"):
            result["aboot_password_encrypted"] = password
        return result
