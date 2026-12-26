"""Parse IOS-XE show service-group state output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import PERCENT, ServiceGroup
from ._fields import add, is_placeholder
from ._security import Lines
from .show_lacp_neighbor_detail import CpuLoad

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_service_group_state import (
        ShowServiceGroupStateResultWithNulls,
    )


class GroupState(TypedDict):
    """State of a service group."""

    state: NotRequired[str]


class ShowServiceGroupStateResult(TypedDict):
    """Load, time source, and states by service group number."""

    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    groups: dict[ServiceGroup, GroupState]


@register(OS.CISCO_IOSXE, "show service-group state")
class ShowServiceGroupStateParser(
    BaseParser[ShowServiceGroupStateResult, "ShowServiceGroupStateResultWithNulls"]
):
    """Parse show service-group state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowServiceGroupStateResult:
        """Read show service-group state output."""
        lines = Lines(output, cls.command)
        result = ShowServiceGroupStateResult(groups={})
        if row := lines.take(
            rf"Load for five secs:\s*{PERCENT}/{PERCENT};\s*one minute:\s*{PERCENT};"
            rf"\s*five minutes:\s*{PERCENT}"
        ):
            load = {
                key: int(value)
                for key, value in zip(
                    (
                        "five_seconds_percent",
                        "five_seconds_interrupt_percent",
                        "one_minute_percent",
                        "five_minutes_percent",
                    ),
                    row.groups(),
                    strict=True,
                )
                if value
            }
            if load:
                result["load"] = cast(CpuLoad, load)
        if source := lines.value("Time source is (.+)"):
            result["time_source"] = source
        lines.expect(r"Group\s+State")
        while lines.rows:
            row = lines.expect(r"(\d+)(?:\s+(.+))?")
            state = GroupState()
            if row[2] and not is_placeholder(row[2]):
                state["state"] = row[2]
            add(result["groups"], row[1], state, row[0])
        if not result["groups"]:
            raise ValueError("Missing service groups")
        return result
