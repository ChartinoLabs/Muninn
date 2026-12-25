"""Parse IOS-XE show group-policy traffic-steering counters output."""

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
    from muninn.nulls.iosxe.show_group_policy_traffic_steering_counters import (
        ShowGroupPolicyTrafficSteeringCountersResultWithNulls,
    )

SourceSgt = Annotated[str, SchemaDoc("Source security group tag.")]
DestinationSgt = Annotated[str, SchemaDoc("Destination security group tag.")]


class Counters(TypedDict, total=False):
    """Hardware redirect count for one SGT pair."""

    hw_redirect: int


class ShowGroupPolicyTrafficSteeringCountersResult(TypedDict):
    """Traffic steering counters by source and destination SGT."""

    groups: dict[SourceSgt, dict[DestinationSgt, Counters]]


@register(OS.CISCO_IOSXE, "show group-policy traffic-steering counters")
class ShowGroupPolicyTrafficSteeringCountersParser(
    BaseParser[
        ShowGroupPolicyTrafficSteeringCountersResult,
        "ShowGroupPolicyTrafficSteeringCountersResultWithNulls",
    ]
):
    """Parse show group-policy traffic-steering counters output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowGroupPolicyTrafficSteeringCountersResult:
        """Read the reported group-policy traffic-steering counters data."""
        body = command_body(output.expandtabs(), cls.command)
        rows = [line for line in body.splitlines() if line.strip()]
        lines = Lines("\n".join(rows[:3]))
        lines.expect("Group Policy traffic-steering counters")
        lines.expect(r"Source SGT\s+Destination SGT\s+HW-redirect")
        lines.expect("-+")
        header = rows[1].replace(" SGT", "_SGT")
        table: dict[str, dict[str, Counters]] = {}
        for row in rows[3:]:
            source, destination, value = table_fields(row, header)
            if not source.isdecimal() or not destination.isdecimal():
                raise ValueError(f"Invalid SGT pair: {row}")
            entry = Counters()
            if has_value(value):
                if not value.isdecimal():
                    raise ValueError(f"Invalid redirect counter: {row}")
                entry["hw_redirect"] = int(value)
            add(table.setdefault(source, {}), destination, entry, row)
        if not table:
            raise ValueError("Missing traffic steering counters")
        return ShowGroupPolicyTrafficSteeringCountersResult(groups=table)
