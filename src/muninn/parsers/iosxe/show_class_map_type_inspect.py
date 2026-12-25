"""Parse IOS-XE show class-map type inspect output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._inspect import NUMBER, ClassMapName, counters, matches
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_class_map_type_inspect import (
        ShowClassMapTypeInspectResultWithNulls,
    )


class ClassMapEntry(TypedDict):
    """Inspection class and its match criteria."""

    protocol: NotRequired[str]
    match_type: str
    id: NotRequired[int]
    matches: NotRequired[list[str]]


class ShowClassMapTypeInspectResult(TypedDict):
    """Inspection classes keyed by name."""

    class_maps: dict[ClassMapName, ClassMapEntry]


@register(
    OS.CISCO_IOSXE,
    r"show class-map type inspect (?P<name>[^\s|]+)",
    doc_template="show class-map type inspect <name>",
)
class ShowClassMapTypeInspectParser(
    BaseParser[ShowClassMapTypeInspectResult, "ShowClassMapTypeInspectResultWithNulls"]
):
    """Parse show class-map type inspect."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowClassMapTypeInspectResult:
        """Read the CLI output."""
        lines = Lines(command_body(output, r"show class-map type inspect \S+"))
        classes: dict[str, ClassMapEntry] = {}
        while lines.rows:
            row = lines.expect(
                rf"Class Map type inspect (?:(\S+) )?(\S+) (\S+)(?: \(id ({NUMBER})\))?"
            )
            identifier = row[4] or lines.expect(rf"\(id ({NUMBER})\)")[1]
            if row[3] in classes:
                raise ValueError(f"Duplicate class map: {row[0]}")
            entry = ClassMapEntry(match_type=row[2], **counters(id=identifier))
            if row[1]:
                entry["protocol"] = row[1]
            if criteria := matches(lines):
                entry["matches"] = criteria
            classes[row[3]] = entry
        if not classes:
            raise ValueError("Missing inspection class map")
        return {"class_maps": classes}
