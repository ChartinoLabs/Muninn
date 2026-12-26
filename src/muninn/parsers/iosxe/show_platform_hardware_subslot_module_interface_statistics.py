"""Parse IOS-XE module HQF queue statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    add,
    cli_lines,
    counter_value,
)
from muninn.parsers.iosxe._platform_module_stats import counter_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_subslot_module_interface_statistics import (  # noqa: E501
        ShowPlatformHardwareSubslotModuleInterfaceStatisticsResultWithNulls,
    )

QueueName = Annotated[str, SchemaDoc("HQF queue name.")]
CounterName = Annotated[str, SchemaDoc("HQF statistic name.")]


class ShowPlatformHardwareSubslotModuleInterfaceStatisticsResult(TypedDict):
    """HQF counters by queue."""

    hqf_queue_stats: dict[QueueName, dict[CounterName, int]]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware subslot (?P<subslot>\d+/\d+)"
    r" module interface (?P<interface>[^\s|]+) statistics",
    doc_template=(
        "show platform hardware subslot <subslot>"
        " module interface <interface> statistics"
    ),
)
class ShowPlatformHardwareSubslotModuleInterfaceStatisticsParser(
    BaseParser[
        ShowPlatformHardwareSubslotModuleInterfaceStatisticsResult,
        "ShowPlatformHardwareSubslotModuleInterfaceStatisticsResultWithNulls",
    ]
):
    """Parse module HQF queue statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareSubslotModuleInterfaceStatisticsResult:
        """Read module HQF queue statistics."""
        lines = cli_lines(output, aligned=True)
        if not lines or not lines[0].startswith("HQF queue stats "):
            raise ValueError(f"Expected HQF queue names: {lines[:1]}")
        queues: dict[str, dict[str, int]] = {}
        starts = []
        for queue in list(re.finditer(r"\S+", lines[0]))[3:]:
            add(queues, queue[0], {}, lines[0])
            starts.append(queue.start())
        seen: set[str] = set()
        for line, name, cells in counter_rows(lines[1:], starts):
            if name in seen:
                raise ValueError(f"Duplicate HQF counter: {line}")
            seen.add(name)
            for counters, raw in zip(queues.values(), cells, strict=True):
                if (count := counter_value(raw, line)) is not None:
                    counters[name] = count
        if not seen:
            raise ValueError("Missing HQF statistics")
        return {"hqf_queue_stats": queues}
