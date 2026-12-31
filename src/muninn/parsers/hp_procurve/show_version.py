"""Parse HP ProCurve 'show version' output."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import fields, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_version import ShowVersionResultWithNulls


class ImageStamp(TypedDict):
    """Build path, timestamp, software version, and image stamp number."""

    path: str
    timestamp: str
    version: str
    number: NotRequired[
        Annotated[str, SchemaDoc("Unlabeled number following the version.")]
    ]


class ShowVersionResult(TypedDict):
    """Image stamp and boot selections."""

    image_stamp: ImageStamp
    boot_image: NotRequired[str]
    boot_rom_version: NotRequired[str]
    active_boot_rom: NotRequired[str]


_BOOT = {
    "Boot Image": "boot_image",
    "Boot ROM Version": "boot_rom_version",
    "Active Boot ROM": "active_boot_rom",
}
_TIMESTAMP = re.compile(r"\s+\S+\s+\d{1,2}\s+\d{4}\s+\d{1,2}:\d{2}:\d{2}")


def _stamp(rows: list[str]) -> ImageStamp:
    path = re.fullmatch(r"\s*Image stamp:\s+(.+)", rows[0])
    if not path or not populated(path[1]) or len(rows) < 3:
        raise ValueError(f"Missing image stamp: {rows}")
    if not _TIMESTAMP.fullmatch(rows[1]):
        raise ValueError(f"Invalid image timestamp: {rows[1]}")
    if not re.fullmatch(r"\s+\S+", rows[2]) or not populated(rows[2].strip()):
        raise ValueError(f"Invalid image version: {rows[2]}")
    stamp = ImageStamp(
        path=path[1],
        timestamp=rows[1].strip(),
        version=rows[2].strip(),
    )
    if len(rows) == 4 and populated(rows[3].strip()):
        if not re.fullmatch(r"\s+\d+", rows[3]):
            raise ValueError(f"Invalid image stamp number: {rows[3]}")
        stamp["number"] = rows[3].strip()
    return stamp


@register(OS.HP_PROCURVE, "show version")
class ShowVersionParser(BaseParser[ShowVersionResult, "ShowVersionResultWithNulls"]):
    """Parse 'show version'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVersionResult:
        """Read the output of 'show version'."""
        rows = lines(output, cls.command)
        end = 4 if len(rows) > 3 and ":" not in rows[3] else 3
        stamp = _stamp(rows[:end])
        result = cast(ShowVersionResult, fields(rows[end:], _BOOT))
        result["image_stamp"] = stamp
        return result
