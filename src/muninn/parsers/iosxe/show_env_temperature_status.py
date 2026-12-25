"""Parse IOS-XE show env temperature status output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_env_temperature_status import (
        ShowEnvTemperatureStatusResultWithNulls,
    )


class ShowEnvTemperatureStatusResult(TypedDict, total=False):
    """Temperature reading and alarm thresholds."""

    temperature_value_c: int
    temperature_state: str
    yellow_threshold_c: int
    red_threshold_c: int


def _temperature_status(lines: Lines) -> ShowEnvTemperatureStatusResult:
    """Read the reported temperature and any alarm thresholds."""
    result: dict[str, int | str] = {}
    for label, key in (
        ("Temperature Value", "temperature_value_c"),
        ("Temperature State", "temperature_state"),
        ("Yellow Threshold", "yellow_threshold_c"),
        ("Red Threshold", "red_threshold_c"),
    ):
        if key == "temperature_state":
            if state := lines.value(r"Temperature State:\s+(.+)"):
                result[key] = state
        elif row := lines.take(
            rf"{label}\s*:\s+(?:(-?\d+) Degree Celsius|"
            rf"{PLACEHOLDER}(?: Degree Celsius)?)"
        ):
            if row[1]:
                result[key] = int(row[1])
    if not result:
        raise ValueError(f"Missing temperature data: {lines.next_line}")
    return cast(ShowEnvTemperatureStatusResult, result)


@register(OS.CISCO_IOSXE, "show env temperature status")
class ShowEnvTemperatureStatusParser(
    BaseParser[
        ShowEnvTemperatureStatusResult, "ShowEnvTemperatureStatusResultWithNulls"
    ]
):
    """Parse show env temperature status output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> ShowEnvTemperatureStatusResult:
        """Extract the reported values."""
        lines = Lines.from_rows(cli_lines(output))
        result = _temperature_status(lines)
        lines.finish()
        return result
