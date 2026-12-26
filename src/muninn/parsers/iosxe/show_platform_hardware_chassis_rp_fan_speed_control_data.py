"""Parse IOS-XE route processor fan speed control data."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import CELL, add, cli_lines, counter_value, is_placeholder, sparse_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_chassis_rp_fan_speed_control_data import (  # noqa: E501
        ShowPlatformHardwareChassisRpFanSpeedControlDataResultWithNulls,
    )


Slot = Annotated[str, SchemaDoc("Chassis slot number.")]


class FanControl(TypedDict, total=False):
    """Fan control values for one slot."""

    type: str
    pwm: int
    io_pwm: int


class ShowPlatformHardwareChassisRpFanSpeedControlDataResult(TypedDict):
    """Fan speed control data by slot."""

    slots: dict[Slot, FanControl]


_ROW = re.compile(rf"(\d+)\s+({CELL})\s+({NUMBER})\s+({NUMBER})")


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware chassis rp (?P<state>\S+) fan-speed-control-data",
    doc_template="show platform hardware chassis rp <state> fan-speed-control-data",
)
class ShowPlatformHardwareChassisRpFanSpeedControlDataParser(
    BaseParser[
        ShowPlatformHardwareChassisRpFanSpeedControlDataResult,
        "ShowPlatformHardwareChassisRpFanSpeedControlDataResultWithNulls",
    ]
):
    """Parse show platform hardware chassis rp <state> fan-speed-control-data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareChassisRpFanSpeedControlDataResult:
        """Extract the reported values."""
        slots: dict[str, FanControl] = {}
        for line in cli_lines(output):
            heading = " ".join(line.split())
            if heading == "Slot Type PWM I/O PWM" or SEPARATOR_DASH_SPACE_RE.fullmatch(
                line
            ):
                continue
            match = _ROW.fullmatch(sparse_row(line, (2, 7, 16)))
            if not match:
                raise ValueError(f"Invalid fan control row: {line}")
            entry = FanControl()
            if not is_placeholder(match[2]):
                entry["type"] = match[2]
            if (pwm := counter_value(match[3], line)) is not None:
                entry["pwm"] = pwm
            if (io := counter_value(match[4], line)) is not None:
                entry["io_pwm"] = io
            add(slots, match[1], entry, line)
        if not slots:
            raise ValueError("Missing fan control rows")
        return ShowPlatformHardwareChassisRpFanSpeedControlDataResult(slots=slots)
