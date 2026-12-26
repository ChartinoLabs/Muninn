"""Parse show subsys name <name> on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_subsys_name import ShowSubsysNameResultWithNulls

SubsystemName = Annotated[str, SchemaDoc("Subsystem name.")]


class Subsystem(TypedDict):
    """Class and version of a subsystem."""

    subsystem_class: str
    version: NotRequired[str]


class ShowSubsysNameResult(TypedDict):
    """Subsystems by name."""

    subsystems: dict[SubsystemName, Subsystem]


@register(
    OS.CISCO_IOSXE,
    r"show subsys name (?P<name>[^\s|]+)",
    doc_template="show subsys name <name>",
)
class ShowSubsysNameParser(
    BaseParser[ShowSubsysNameResult, "ShowSubsysNameResultWithNulls"]
):
    """Parse show subsys name <name> on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSubsysNameResult:
        """Index subsystems by name and preserve version formatting."""
        lines = Lines(output, r"show subsys name \S+")
        lines.expect(r"Name\s+Class\s+Version")
        entries: dict[str, Subsystem] = {}
        while lines.rows:
            if (
                len(lines.rows) > 1
                and len(lines.next_line.split()) == 1
                and len(lines.rows[1].split()) == 2
            ):
                name = lines.rows.popleft()
                lines.rows[0] = f"{name} {lines.rows[0]}"
            row = lines.expect(rf"(\S+)\s+(\S+)\s+(?:(\d+(?:\.\d+)+)|{PLACEHOLDER})")
            entry = Subsystem(subsystem_class=row[2])
            if row[3]:
                entry["version"] = row[3]
            add(entries, row[1], entry, row[0])
        if not entries:
            raise ValueError("Missing subsystems")
        return {"subsystems": entries}
