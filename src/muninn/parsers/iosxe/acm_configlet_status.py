"""Parse acm configlet status on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines, is_reported
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.acm_configlet_status import (
        AcmConfigletStatusResultWithNulls,
    )

ConfigletName = Annotated[str, SchemaDoc("Configlet name.")]


class Configlet(TypedDict):
    """Configlet origin and numbered CLI data."""

    terminal: str
    user: NotRequired[str]
    cli_count: NotRequired[int]
    data: dict[SequenceNumber, str]


class AcmConfigletStatusResult(TypedDict):
    """Configlets by name."""

    configlets: dict[ConfigletName, Configlet]


@register(OS.CISCO_IOSXE, "acm configlet status")
class AcmConfigletStatusParser(
    BaseParser[AcmConfigletStatusResult, "AcmConfigletStatusResultWithNulls"]
):
    """Parse acm configlet status on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> AcmConfigletStatusResult:
        """Keep numbered commands, including repeated configuration lines."""
        lines = Lines(output, cls.command)
        configlets: dict[str, Configlet] = {}
        while lines.rows:
            name = lines.expect(r"Configlet Name\s*:\s*(\S+)")
            origin = lines.expect(r"Terminal, User\s*:\s*([^,]+),\s*(.*)")
            count = lines.take(r"CLI Count\s*:\s*" + NUMBER)
            lines.expect(r"Configlet Data\s*:")
            entry = Configlet(terminal=origin[1], data={})
            if count and count[1]:
                entry["cli_count"] = int(count[1])
            if is_reported(origin[2]):
                entry["user"] = origin[2]
            while row := lines.take(r"(\d+)\s{1,3}(.+)"):
                add(entry["data"], row[1], row[2], row[0])
            add(configlets, name[1], entry, name[0])
        return {"configlets": configlets}
