"""Parse Alcatel-Lucent AOS 'show system' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import details, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_system import ShowSystemResultWithNulls


class System(TypedDict, total=False):
    """System identity, uptime, and clock."""

    description: str
    object_id: str
    up_time: str
    contact: str
    name: str
    location: str
    services: int
    date_and_time: str


class FlashModule(TypedDict, total=False):
    """Flash usage and comments."""

    available_bytes: int
    comments: str


class FlashSpace(TypedDict):
    """Flash space reported by the primary CMM."""

    primary_cmm: FlashModule


class ShowSystemResult(TypedDict):
    """System and flash space sections."""

    system: System
    flash_space: NotRequired[FlashSpace]


_FIELDS = {
    "Description": "description",
    "Object ID": "object_id",
    "Up Time": "up_time",
    "Contact": "contact",
    "Name": "name",
    "Location": "location",
    "Services": "services",
    "Date & Time": "date_and_time",
}


@register(OS.ALCATEL_AOS, "show system")
class ShowSystemParser(BaseParser[ShowSystemResult, "ShowSystemResultWithNulls"]):
    """Parse 'show system'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemResult:
        """Parse the output of 'show system'."""
        rows = lines(output, cls.command)
        if not rows or rows[0] != "System:":
            raise ValueError(f"Missing System heading: {rows[:1]}")
        end = rows.index("Flash Space:") if "Flash Space:" in rows else len(rows)
        fields = details(rows[1:end], _FIELDS, numbers=("services",))
        if not fields:
            raise ValueError("Missing system fields")
        result = ShowSystemResult(system=cast(System, fields))
        if end < len(rows):
            if rows[end + 1 : end + 2] != ["Primary CMM:"] or len(rows) == end + 2:
                raise ValueError(f"Invalid flash space section: {rows[end:]}")
            flash = details(
                rows[end + 2 :],
                {"Available (bytes)": "available_bytes", "Comments": "comments"},
                numbers=("available_bytes",),
            )
            if flash:
                result["flash_space"] = {"primary_cmm": cast(FlashModule, flash)}
        return result
