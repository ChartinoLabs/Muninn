"""Parse IOS-XE platform management interface."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_management_interface import (
        ShowPlatformManagementInterfaceResultWithNulls,
    )


class ShowPlatformManagementInterfaceResult(TypedDict):
    """Management port reported by the platform."""

    management_interface: str


@register(OS.CISCO_IOSXE, "show platform management-interface")
class ShowPlatformManagementInterfaceParser(
    BaseParser[
        ShowPlatformManagementInterfaceResult,
        "ShowPlatformManagementInterfaceResultWithNulls",
    ]
):
    """Parse platform management interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformManagementInterfaceResult:
        """Read management interface from the CLI output."""
        lines = Lines(output, "show platform management-interface")
        name = lines.expect(rf"Management interface is ({INTERFACE_NAME})")[1]
        lines.finish()
        return ShowPlatformManagementInterfaceResult(
            management_interface=canonical_interface_name(name, os=OS.CISCO_IOSXE)
        )
