"""Parse IOS-XE show policy-map class output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._policy_map_stats import ClassName
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_class import (
        ShowPolicyMapClassResultWithNulls,
    )


class Priority(TypedDict, total=False):
    """Priority level and percentage allocation."""

    level: int
    percent: int


class ClassEntry(TypedDict):
    """Configuration printed for the selected class."""

    priority: Priority


class ShowPolicyMapClassResult(TypedDict):
    """Classes keyed by the printed class name."""

    classes: dict[ClassName, ClassEntry]


@register(
    OS.CISCO_IOSXE,
    r"show policy-map (?P<policy_name>[^\s|]+) class (?P<class_name>[^\s|]+)",
    doc_template="show policy-map <policy-name> class <class-name>",
)
class ShowPolicyMapClassParser(
    BaseParser[ShowPolicyMapClassResult, "ShowPolicyMapClassResultWithNulls"]
):
    """Parse show policy-map class output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapClassResult:
        """Read the reported policy-map class data."""
        lines = Lines(command_body(output, r"show policy-map \S+ class \S+"))
        header = lines.expect(r"Class (\S+)")
        row = lines.expect(rf"priority level ({NUMBER}) ({NUMBER}) \(%\)")
        lines.finish()
        entry = ClassEntry(priority=Priority(**counters(level=row[1], percent=row[2])))
        return ShowPolicyMapClassResult(classes={header[1]: entry})
