"""Parse IOS-XE show group-policy traffic-steering permissions output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value, table_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_group_policy_traffic_steering_permissions import (
        ShowGroupPolicyTrafficSteeringPermissionsResultWithNulls,
    )

SourceSgt = Annotated[str, SchemaDoc("Source security group tag.")]
DestinationSgt = Annotated[str, SchemaDoc("Destination security group tag.")]


class Permission(TypedDict, total=False):
    """Reported steering policy for one SGT pair."""

    steering_policy: str


class ShowGroupPolicyTrafficSteeringPermissionsResult(TypedDict):
    """Traffic steering permissions by source and destination SGT."""

    groups: dict[SourceSgt, dict[DestinationSgt, Permission]]


@register(OS.CISCO_IOSXE, "show group-policy traffic-steering permissions")
class ShowGroupPolicyTrafficSteeringPermissionsParser(
    BaseParser[
        ShowGroupPolicyTrafficSteeringPermissionsResult,
        "ShowGroupPolicyTrafficSteeringPermissionsResultWithNulls",
    ]
):
    """Parse show group-policy traffic-steering permissions output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowGroupPolicyTrafficSteeringPermissionsResult:
        """Read the reported group-policy traffic-steering permissions data."""
        body = command_body(output.expandtabs(), cls.command)
        rows = [line for line in body.splitlines() if line.strip()]
        lines = Lines("\n".join(rows[:3]))
        lines.expect("Group Policy traffic-steering permissions")
        lines.expect(r"Source SGT\s+Destination SGT\s+Steering Policy")
        lines.expect("-+")
        header = (
            rows[1]
            .replace(" SGT", "_SGT")
            .replace("Steering Policy", "Steering_Policy")
        )
        table: dict[str, dict[str, Permission]] = {}
        for row in rows[3:]:
            source, destination, value = table_fields(row, header)
            if not source.isdecimal() or not destination.isdecimal():
                raise ValueError(f"Invalid SGT pair: {row}")
            entry = Permission()
            if has_value(value):
                entry["steering_policy"] = value
            add(table.setdefault(source, {}), destination, entry, row)
        if not table:
            raise ValueError("Missing traffic steering permissions")
        return ShowGroupPolicyTrafficSteeringPermissionsResult(groups=table)
