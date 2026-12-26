"""Parse IOS-XE show cce cpdp bindings output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cce_cpdp_bindings import (
        ShowCceCpdpBindingsResultWithNulls,
    )


TargetId = Annotated[str, SchemaDoc("Target class group ID.")]
GroupId = Annotated[str, SchemaDoc("Class group ID.")]
ClassId = Annotated[str, SchemaDoc("Class ID.")]


class Binding(TypedDict):
    """Class name and feature."""

    name: str
    feature: NotRequired[str]


class Group(TypedDict):
    """Classes in a named class group."""

    name: str
    classes: dict[ClassId, Binding]


class Target(TypedDict):
    """Class groups on a target interface."""

    interface: str
    class_groups: dict[GroupId, Group]


class ShowCceCpdpBindingsResult(TypedDict):
    """CPDP bindings by target class group ID."""

    target_class_groups: dict[TargetId, Target]


def _group(lines: Lines, name: str) -> Group:
    group = Group(name=name, classes={})
    while row := lines.take(r"Class (\S+) \((.+)\)"):
        entry = Binding(name=row[2])
        if value := lines.value(r"Feature (.+)"):
            entry["feature"] = value
        add(group["classes"], row[1], entry, row[0])
    return group


@register(OS.CISCO_IOSXE, "show cce cpdp bindings")
class ShowCceCpdpBindingsParser(
    BaseParser[ShowCceCpdpBindingsResult, "ShowCceCpdpBindingsResultWithNulls"]
):
    """Parse show cce cpdp bindings on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.QOS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCceCpdpBindingsResult:
        """Read show cce cpdp bindings output."""
        lines = Lines(output, "show cce cpdp bindings")
        result = ShowCceCpdpBindingsResult(target_class_groups={})
        while lines.rows:
            row = lines.expect(rf"Target Class Group id (\S+) \(({INTERFACE_NAME})\):")
            target = Target(
                interface=canonical_interface_name(row[2], os=OS.CISCO_IOSXE),
                class_groups={},
            )
            add(result["target_class_groups"], row[1], target, row[0])
            while group := lines.take(r"Class Group id (\S+) \((.+)\)"):
                add(target["class_groups"], group[1], _group(lines, group[2]), group[0])
        return result
