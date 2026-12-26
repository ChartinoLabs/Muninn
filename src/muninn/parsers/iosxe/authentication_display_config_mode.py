"""Parse IOS-XE authentication display config-mode output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.authentication_display_config_mode import (
        AuthenticationDisplayConfigModeResultWithNulls,
    )


class AuthenticationDisplayConfigModeResult(TypedDict):
    """Current authentication configuration mode."""

    configuration_mode: str


@register(OS.CISCO_IOSXE, "authentication display config-mode")
class AuthenticationDisplayConfigModeParser(
    BaseParser[
        AuthenticationDisplayConfigModeResult,
        "AuthenticationDisplayConfigModeResultWithNulls",
    ]
):
    """Parse authentication display config-mode on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> AuthenticationDisplayConfigModeResult:
        """Read the CLI output."""
        lines = Lines(output, "authentication display config-mode")
        row = lines.expect(r"Current configuration mode is (.+)")
        if not has_value(row[1]):
            raise ValueError(f"Missing configuration mode: {row[0]}")
        lines.finish()
        return AuthenticationDisplayConfigModeResult(configuration_mode=row[1])
