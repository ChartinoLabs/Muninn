"""Parser for 'show platform hardware authentication status' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_authentication_status import (
        ShowPlatformHardwareAuthenticationStatusResultWithNulls,
    )


ComponentName = Annotated[str, SchemaDoc("Hardware component name.")]


class ComponentAuthEntry(TypedDict):
    """Schema for a single component's authentication status."""

    status: str


class SwitchEntry(TypedDict):
    """Schema for a switch containing component authentication entries."""

    components: dict[ComponentName, ComponentAuthEntry]


class ShowPlatformHardwareAuthenticationStatusResult(TypedDict):
    """Schema for 'show platform hardware authentication status' parsed output."""

    components: NotRequired[dict[ComponentName, ComponentAuthEntry]]
    switches: NotRequired[dict[SwitchNumber, SwitchEntry]]


# Switch header: "Switch 1:" or "Switch 2:"
_SWITCH_HEADER = re.compile(r"^Switch\s+(?P<num>\d+)\s*:\s*$")

# Authentication line:
#   "Mainboard Authentication:     Passed"
#   "Fan Tray Authentication:  pass"
#   "Line Card:1 Authentication:  pass"
#   "SUP 0 Authentication:  pass"
#   "SSD FRU Authentication:  Not Available"
_AUTH_LINE = re.compile(
    r"^\s*(?P<component>.+?)\s+Authentication:\s+(?P<status>.+?)\s*$"
)


def _parse_lines(lines: list[str]) -> ShowPlatformHardwareAuthenticationStatusResult:
    """Group components only under printed switch headings."""
    result = ShowPlatformHardwareAuthenticationStatusResult()
    current_switch: str | None = None

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue

        # Skip the command echo line
        if stripped.lower().startswith("show platform"):
            continue

        switch_match = _SWITCH_HEADER.match(stripped)
        if switch_match:
            current_switch = switch_match.group("num")
            continue

        auth_match = _AUTH_LINE.match(stripped)
        if auth_match:
            component = auth_match.group("component").strip()
            status = auth_match.group("status").strip()

            if current_switch is None:
                components = result.setdefault("components", {})
            else:
                switches = result.setdefault("switches", {})
                switch = switches.setdefault(current_switch, SwitchEntry(components={}))
                components = switch["components"]
            components[component] = ComponentAuthEntry(status=status)

    return result


@register(OS.CISCO_IOSXE, "show platform hardware authentication status")
class ShowPlatformHardwareAuthenticationStatusParser(
    BaseParser[
        ShowPlatformHardwareAuthenticationStatusResult,
        "ShowPlatformHardwareAuthenticationStatusResultWithNulls",
    ],
):
    """Parser for 'show platform hardware authentication status' command.

    Example output::

        Switch 1:
            Mainboard Authentication:     Passed
            FRU Authentication:           Not Available
            Stack Cable A Authentication: Passed

    Or for chassis-based platforms::

           Fan Tray Authentication:  pass
        Line Card:1 Authentication:  pass
               SUP0 Authentication:  pass
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.PLATFORM,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareAuthenticationStatusResult:
        """Parse 'show platform hardware authentication status' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Component statuses grouped by switch when headings are present.

        Raises:
            ValueError: If no authentication data is found.
        """
        lines = output.splitlines()
        result = _parse_lines(lines)

        if not result:
            msg = "No hardware authentication status data found in output"
            raise ValueError(msg)

        return result
