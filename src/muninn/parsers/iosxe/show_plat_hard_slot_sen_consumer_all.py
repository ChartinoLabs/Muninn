"""Parse IOS-XE show plat hard slot sen consumer all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, is_placeholder, sparse_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_plat_hard_slot_sen_consumer_all import (
        ShowPlatHardSlotSenConsumerAllResultWithNulls,
    )


SensorId = Annotated[str, SchemaDoc("Sensor ID.")]


class Sensor(TypedDict):
    """Sensor name, signed reading and last poll time."""

    name: str
    data: NotRequired[int]
    last_poll: NotRequired[str]


class ShowPlatHardSlotSenConsumerAllResult(TypedDict):
    """Sensor consumer registration and readings."""

    registration: NotRequired[str]
    sensors: dict[SensorId, Sensor]


_ROW = re.compile(rf"(.+?)\s+(\d+)\s+({CELL})\s+({CELL})")


def _sensor_row(line: str) -> re.Match[str] | None:
    if match := _ROW.fullmatch(sparse_row(line, (17, 22, 35))):
        return match
    # A full name can abut the ID at column 18.
    if line[17:18].strip() and line[18:19].isdigit():
        return _ROW.fullmatch(line[:18] + " " + line[18:])
    return None


def _sensor(match: re.Match[str]) -> Sensor:
    entry = Sensor(name=match[1])
    if not is_placeholder(match[3]):
        if not re.fullmatch(r"-?\d+", match[3]):
            raise ValueError(f"Invalid sensor reading: {match[0]}")
        entry["data"] = int(match[3])
    if not is_placeholder(match[4]):
        entry["last_poll"] = match[4]
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show plat hard slot (?P<slot>\S+) sen consumer all",
    doc_template="show plat hard slot <slot> sen consumer all",
)
class ShowPlatHardSlotSenConsumerAllParser(
    BaseParser[
        ShowPlatHardSlotSenConsumerAllResult,
        "ShowPlatHardSlotSenConsumerAllResultWithNulls",
    ]
):
    """Parse show plat hard slot sen consumer all."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ENVIRONMENT, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatHardSlotSenConsumerAllResult:
        """Read the CLI output."""
        result = ShowPlatHardSlotSenConsumerAllResult(sensors={})
        output = re.sub(r"(?m)^([^\r\n]{18,})\r?\n {18}(?=\d+ )", r"\1 ", output)
        for line in cli_lines(output):
            if " ".join(
                line.split()
            ) == "Name Id Data Last Poll" or SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if match := re.fullmatch(r"Registration:\s*(.+)", line):
                if "registration" in result:
                    raise ValueError(f"Duplicate registration: {line}")
                if not is_placeholder(match[1]):
                    result["registration"] = match[1]
            elif match := _sensor_row(line):
                add(result["sensors"], match[2], _sensor(match), line)
            else:
                raise ValueError(f"Invalid sensor row: {line}")
        if not result["sensors"]:
            raise ValueError("Missing sensor readings")
        return result
