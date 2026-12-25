"""Parse IOS-XE show policy-map type inspect output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._inspect import ClassMapName, PolicyMapName, policy_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_type_inspect import (
        ShowPolicyMapTypeInspectResultWithNulls,
    )


class ClassEntry(TypedDict):
    """Action, when printed, for an inspection class."""

    action: NotRequired[str]


class PolicyMapEntry(TypedDict):
    """Classes in an inspection policy."""

    classes: dict[ClassMapName, ClassEntry]


class ShowPolicyMapTypeInspectResult(TypedDict):
    """Inspection policy maps by name."""

    policy_maps: dict[PolicyMapName, PolicyMapEntry]


def _classes(lines: Lines) -> dict[str, ClassEntry]:
    classes: dict[str, ClassEntry] = {}
    while row := lines.take(r"Class\s+(\S+)"):
        if row[1] in classes:
            raise ValueError(f"Duplicate class: {row[0]}")
        entry: ClassEntry = {}
        if action := lines.value(r"(?!Class\b)(not set|\S+(?:\s+log)?)"):
            entry["action"] = action
        classes[row[1]] = entry
    if not classes:
        raise ValueError(f"Expected policy class: {lines.next_line}")
    return classes


@register(OS.CISCO_IOSXE, "show policy-map type inspect pmap")
@register(OS.CISCO_IOSXE, "show policy-map type inspect")
class ShowPolicyMapTypeInspectParser(
    BaseParser[
        ShowPolicyMapTypeInspectResult, "ShowPolicyMapTypeInspectResultWithNulls"
    ]
):
    """Parse show policy-map type inspect."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapTypeInspectResult:
        """Read the CLI output."""
        lines = policy_lines(
            command_body(output, r"show policy-map type inspect(?: pmap)?")
        )
        policies: dict[str, PolicyMapEntry] = {}
        while lines.rows:
            row = lines.expect(r"Policy Map type inspect\s+(\S+)")
            if row[1] in policies:
                raise ValueError(f"Duplicate policy: {row[0]}")
            policies[row[1]] = PolicyMapEntry(classes=_classes(lines))
        if not policies:
            raise ValueError("Missing inspection policy")
        return {"policy_maps": policies}
