"""Parse IOS-XE show policy-map type access-control interface input."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._inspect import join_class_headers
from muninn.parsers.iosxe._policy_map_stats import (
    CLASS_HEADER,
    ClassName,
    ClassStats,
    PolicyName,
    read_stats,
)
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_type_access_control_interface_input import (
        ShowPolicyMapTypeAccessControlInterfaceInputResultWithNulls,
    )


class ClassMap(ClassStats):
    """Access control class, action, and any nested policy."""

    action: NotRequired[str]
    child_policy: NotRequired[str]
    child_classes: NotRequired[dict[ClassName, "ClassMap"]]


class ServicePolicy(TypedDict):
    """Access control classes attached to an interface."""

    direction: str
    classes: dict[ClassName, ClassMap]


class ShowPolicyMapTypeAccessControlInterfaceInputResult(TypedDict):
    """Input policies by interface and policy name."""

    interfaces: dict[InterfaceName, dict[PolicyName, ServicePolicy]]


def _class(lines: Lines, match_type: str) -> ClassMap:
    entry = ClassMap(match_type=match_type)
    read_stats(lines, entry)
    if action := lines.value(r"(not set|[a-zA-Z][\w-]*|N/A|--?)"):
        entry["action"] = action
    return entry


def _parent_class(match_type: str, rows: list[str]) -> ClassMap:
    for row in rows:
        if re.fullmatch(r"\S+", row):
            raise ValueError(f"Unexpected row outside class: {row}")
    lines = Lines("\n".join(rows))
    entry = _class(lines, match_type)
    if child := lines.take(r"Service-policy access-control\s*:\s*(\S+)"):
        entry["child_policy"] = child[1]
        while header := lines.take(CLASS_HEADER):
            nested = _class(lines, header[2])
            add(entry.setdefault("child_classes", {}), header[1], nested, header[0])
    lines.finish()
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show policy-map type access-control interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) input",
    doc_template="show policy-map type access-control interface <interface> input",
)
class ShowPolicyMapTypeAccessControlInterfaceInputParser(
    BaseParser[
        ShowPolicyMapTypeAccessControlInterfaceInputResult,
        "ShowPolicyMapTypeAccessControlInterfaceInputResultWithNulls",
    ]
):
    """Parse show policy-map type access-control interface input."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapTypeAccessControlInterfaceInputResult:
        """Read the reported policy-map type access-control interface input data."""
        rows = cli_lines(join_class_headers(output), aligned=True)
        if len(rows) < 3 or not re.fullmatch(INTERFACE_NAME, rows[0].strip()):
            raise ValueError(f"Invalid access control interface: {rows[:1]}")
        interface = canonical_interface_name(rows[0].strip(), os=OS.CISCO_IOSXE)
        policy = re.fullmatch(
            r"Service-policy access-control (\S+): (\S+)", rows[1].strip()
        )
        if not policy:
            raise ValueError(f"Unexpected service policy: {rows[1]}")
        # Parent and child class names can coincide. Only a class at the
        # original indentation starts a new parent.
        indent = rows[2][: len(rows[2]) - len(rows[2].lstrip())]
        classes: dict[str, ClassMap] = {}
        for header, body in blocks(rows[2:], indent + CLASS_HEADER):
            add(classes, header[1], _parent_class(header[2], body), header[0])
        entry = ServicePolicy(direction=policy[1], classes=classes)
        return ShowPolicyMapTypeAccessControlInterfaceInputResult(
            interfaces={interface: {policy[2]: entry}}
        )
