"""Parse IOS-XE show service-group stats output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import ServiceGroup, properties
from ._fields import add, counter_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_service_group_stats import (
        ShowServiceGroupStatsResultWithNulls,
    )


class GlobalStatistics(TypedDict):
    """Global service group counts."""

    number_of_groups: NotRequired[int]
    number_of_members: NotRequired[int]


class GroupStatistics(TypedDict):
    """Counts of interfaces, members, and membership changes."""

    number_of_interfaces: NotRequired[int]
    number_of_members: NotRequired[int]
    service_instance: NotRequired[int]
    sub_interface: NotRequired[int]
    members_joined: NotRequired[int]
    members_left: NotRequired[int]


class ShowServiceGroupStatsResult(TypedDict):
    """Global and per-group statistics."""

    global_statistics: GlobalStatistics
    groups: NotRequired[dict[ServiceGroup, GroupStatistics]]


def _statistics(lines: Lines) -> GroupStatistics:
    # The member breakdown is the only row printed without a colon.
    fields = {
        "Number of Interfaces:": "number_of_interfaces",
        "Number of members:": "number_of_members",
        "Service Instance": "service_instance",
        "Sub-interface": "sub_interface",
        "Members joined:": "members_joined",
        "Members left:": "members_left",
    }
    result: dict[str, int] = {}
    seen: set[str] = set()
    while lines.rows and not lines.next_line.startswith("Service Group "):
        row = lines.expect(r"(.+?:|Service Instance|Sub-interface)(?:\s+(.+))?")
        key = fields.get(row[1])
        if not key or key in seen:
            raise ValueError(f"Unexpected or duplicate group statistic: {row[0]}")
        seen.add(key)
        if (count := counter_value(row[2] or "", row[0])) is not None:
            result[key] = count
    if not seen:
        raise ValueError(f"Missing group statistics before: {lines.next_line}")
    return cast(GroupStatistics, result)


@register(OS.CISCO_IOSXE, "show service-group stats")
class ShowServiceGroupStatsParser(
    BaseParser[ShowServiceGroupStatsResult, "ShowServiceGroupStatsResultWithNulls"]
):
    """Parse show service-group stats."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowServiceGroupStatsResult:
        """Read show service-group stats output."""
        lines = Lines(output, cls.command)
        lines.expect("Service Group global statistics:")
        totals = cast(GlobalStatistics, properties(lines, GlobalStatistics))
        result = ShowServiceGroupStatsResult(global_statistics=totals)
        while lines.rows:
            row = lines.expect(r"Service Group (\d+) statistics:")
            add(result.setdefault("groups", {}), row[1], _statistics(lines), row[0])
        return result
