"""Parse Huawei SmartAX display temperature output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    SlotId,
    columns,
    insert,
    lines,
    match,
    present,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_temperature import (
        DisplayTemperatureResultWithNulls,
    )


class Reading(TypedDict, total=False):
    """Board name and both reported temperatures."""

    board_name: str
    temperature_c: int
    temperature_f: int


class DisplayTemperatureResult(TypedDict):
    """Board temperatures by slot."""

    slots: dict[SlotId, Reading]


@register(OS.HUAWEI_SMARTAX, "display temperature")
class DisplayTemperatureParser(
    BaseParser[DisplayTemperatureResult, "DisplayTemperatureResultWithNulls"]
):
    """Parse display temperature."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> DisplayTemperatureResult:
        """Read the reported temperature data."""
        slots: dict[str, Reading] = {}
        for row in lines(output):
            found = match(
                r"SlotID:\s*(\d+)\s+BoardName:\s*(\S+)\s+Temperature:\s*(.+)",
                row,
            )
            values = [found[2], "", ""]
            if present(found[3]):
                pair = match(r"(\S+)C\(\s*(\S+)F\)", found[3])
                values[1:] = pair.groups()
            reading = columns(
                row,
                values,
                ("board_name", "temperature_c", "temperature_f"),
                temperature_c=int,
                temperature_f=int,
            )
            insert(slots, found[1], cast(Reading, reading), row)
        return {"slots": slots}
