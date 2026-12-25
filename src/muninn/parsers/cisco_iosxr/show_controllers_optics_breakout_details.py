"""Parse IOS-XR show controllers optics <port> breakout-details."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import Lines, placeholder, without_prompt

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics_breakout_details import (
        ShowControllersOpticsBreakoutDetailsResultWithNulls,
    )


class ShowControllersOpticsBreakoutDetailsResult(TypedDict):
    """Breakout configuration for an optics port."""

    optics_port: str
    number_of_breakouts: NotRequired[int]
    physical_channels_per_interface: NotRequired[int]
    interface_speed_g: NotRequired[int]


@register(
    OS.CISCO_IOSXR,
    r"show controllers? optics (?P<port>\d+(?:/\d+)+) breakout-details",
    doc_template="show controllers optics <port> breakout-details",
)
class ShowControllersOpticsBreakoutDetailsParser(
    BaseParser[
        ShowControllersOpticsBreakoutDetailsResult,
        "ShowControllersOpticsBreakoutDetailsResultWithNulls",
    ]
):
    """Parse show controllers optics <port> breakout-details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersOpticsBreakoutDetailsResult:
        """Read show controllers optics breakout-details output."""
        lines = Lines(without_prompt(output))
        port = lines.require(r"Optics Port\s*:\s*(\S+)")[1]
        fields: dict[str, object] = {
            "optics_port": canonical_interface_name(port, os=OS.CISCO_IOSXR)
        }
        for label, field in (
            ("No:of Breakouts", "number_of_breakouts"),
            ("Physical Channels per intf", "physical_channels_per_interface"),
            ("Interface Speed", "interface_speed_g"),
        ):
            if row := lines.take(rf"{label}\s*:\s*(.+)"):
                value = row[1]
                if field == "interface_speed_g" and not placeholder(value):
                    if not value.endswith("G"):
                        raise ValueError(f"Invalid speed: {row[0]}")
                    value = value[:-1]
                if not placeholder(value):
                    if not value.isdigit():
                        raise ValueError(f"Invalid breakout row: {row[0]}")
                    fields[field] = int(value)
        if lines.line:
            raise ValueError(f"Unexpected breakout row: {lines.line}")
        return cast(ShowControllersOpticsBreakoutDetailsResult, fields)
