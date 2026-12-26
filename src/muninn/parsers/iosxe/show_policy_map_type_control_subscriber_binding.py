"""Parse IOS-XE subscriber control policy bindings."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_type_control_subscriber_binding import (
        ShowPolicyMapTypeControlSubscriberBindingResultWithNulls,
    )

PolicyMapName = Annotated[str, SchemaDoc("Subscriber control policy name.")]


class ShowPolicyMapTypeControlSubscriberBindingResult(TypedDict):
    """Bound interfaces by policy name."""

    policy_maps: dict[PolicyMapName, list[str]]


@register(
    OS.CISCO_IOSXE,
    r"show policy-map type control subscriber binding (?P<policy_name>[^\s|]+)",
    doc_template="show policy-map type control subscriber binding <policy-name>",
)
class ShowPolicyMapTypeControlSubscriberBindingParser(
    BaseParser[
        ShowPolicyMapTypeControlSubscriberBindingResult,
        "ShowPolicyMapTypeControlSubscriberBindingResultWithNulls",
    ]
):
    """Parse subscriber control policy bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapTypeControlSubscriberBindingResult:
        """Read the reported entries."""
        lines = Lines(output, r"show policy-map type control subscriber binding \S+")
        heading = lines.expect(r"Policy Name\s+Bound To Interface\(s\)")
        lines.expect(r"-+\s+-+")
        policies: dict[str, list[str]] = {}
        while lines.rows:
            if (
                len(lines.rows) > 1
                and len(lines.next_line) >= heading[0].index("Bound")
                and len(lines.next_line.split()) == 1
            ):
                name = lines.rows.popleft()
                lines.rows[0] = name + " " + lines.next_line
            row = lines.expect(rf"(\S+)\s+({INTERFACE_NAME})")
            interfaces = [canonical_interface_name(row[2], os=OS.CISCO_IOSXE)]
            while continuation := lines.take(INTERFACE_NAME):
                name = canonical_interface_name(continuation[0], os=OS.CISCO_IOSXE)
                if name in interfaces:
                    raise ValueError(f"Duplicate bound interface: {continuation[0]}")
                interfaces.append(name)
            add(policies, row[1], interfaces, row[0])
        if not policies:
            raise ValueError("Missing subscriber bindings")
        return ShowPolicyMapTypeControlSubscriberBindingResult(policy_maps=policies)
