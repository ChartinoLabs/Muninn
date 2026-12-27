"""Parse IOS-XE FED QoS queue stats internal CPU policer output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_qos import YES_NO, QueueId, numbers, report, values
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_qos_queue_stats_internal_cpu_policer import (  # noqa: E501
        ShowPlatformHardwareFedQosQueueStatsInternalCpuPolicerResultWithNulls,
    )


PolicerIndex = Annotated[str, SchemaDoc("Policer index.")]


class Queue(TypedDict, total=False):
    """CPU queue settings and drops."""

    policer_index: str
    queue_name: str
    enabled: bool
    default_rate: int
    set_rate: int
    drop_bytes: int
    drop_frames: int


class Policer(TypedDict, total=False):
    """Traffic accepted and dropped by the policer."""

    accept_bytes: int
    accept_frames: int
    drop_bytes: int
    drop_frames: int


class Settings(TypedDict):
    """Level one policers and rates for a second level policer."""

    level_1: list[str]
    default_rate: NotRequired[int]
    set_rate: NotRequired[int]


class Config(TypedDict, total=False):
    """Second level configuration for one CPU queue."""

    level_1: str
    level_2: str
    queue_name: str
    enabled: bool


class CppClass(TypedDict):
    """CPP class name and associated queue names."""

    name: str
    queues: list[str]


class ShowPlatformHardwareFedQosQueueStatsInternalCpuPolicerResult(TypedDict):
    """CPU queues, policers at both levels, and CPP mappings."""

    queues: dict[QueueId, Queue]
    policers: dict[PolicerIndex, Policer]
    second_level_policers: dict[PolicerIndex, Policer]
    settings: dict[PolicerIndex, Settings]
    second_level_config: dict[QueueId, Config]
    cpp_classes: dict[PolicerIndex, CppClass]


def _queues(lines: Lines) -> dict[str, Queue]:
    lines.expect("CPU Queue Statistics")
    lines.expect(r"\(default\) \(set\) Queue Queue")
    lines.expect(
        r"QId PlcIdx Queue Name Enabled Rate Rate Drop\(Bytes\) Drop\(Frames\)"
    )
    queues: dict[str, Queue] = {}
    pattern = rf"(\d+) ({NUMBER}) (.+?) ({CELL})" + rf" ({NUMBER})" * 4
    while row := lines.take(pattern):
        names = "policer_index queue_name"
        entry = values(
            row[0],
            names + " enabled default_rate set_rate drop_bytes drop_frames",
            list(row.groups()[1:]),
            strings=names,
            flags={"enabled": YES_NO},
        )
        add(queues, row[1], cast(Queue, entry), row[0])
    lines.take(
        r"\* NOTE: CPU queue policer rates are configured to the closest"
        " hardware supported value"
    )
    lines.expect("CPU Queue Policer Statistics")
    lines.expect("Policer Policer Accept Policer Accept Policer Drop Policer Drop")
    lines.expect("Index Bytes Frames Bytes Frames")
    return queues


def _policers(lines: Lines) -> dict[str, Policer]:
    result: dict[str, Policer] = {}
    while row := lines.take(r"(\d+) (.+)"):
        counts = numbers(
            row[0],
            "accept_bytes accept_frames drop_bytes drop_frames",
            re.findall(CELL, row[2]),
        )
        add(result, row[1], cast(Policer, counts), row[0])
    return result


def _settings(lines: Lines) -> dict[str, Settings]:
    lines.expect("Policer Index Mapping and Settings")
    lines.expect(r"level-2 : level-1 \(default\) \(set\)")
    lines.expect("PlcIndex : PlcIndex rate rate")
    settings: dict[str, Settings] = {}
    while row := lines.take(rf"(\d+) : (\d+(?: \d+)*) ({CELL}) ({CELL})"):
        entry = cast(
            Settings, numbers(row[0], "default_rate set_rate", [row[3], row[4]])
        )
        entry["level_1"] = row[2].split()
        add(settings, row[1], entry, row[0])
    return settings


def _config(lines: Lines) -> dict[str, Config]:
    lines.expect("Second Level Policer Config")
    lines.expect("level-1 level-2 level-2")
    lines.expect("QId PlcIdx PlcIdx Queue Name Enabled")
    entries: dict[str, Config] = {}
    names = "level_1 level_2 queue_name"
    while row := lines.take(rf"(\d+) ({NUMBER}) ({NUMBER}) (.+?) ({CELL})"):
        entry = values(
            row[0],
            names + " enabled",
            list(row.groups()[1:]),
            strings=names,
            flags={"enabled": YES_NO},
        )
        add(entries, row[1], cast(Config, entry), row[0])
    return entries


def _classes(lines: Lines) -> dict[str, CppClass]:
    lines.expect("CPP Classes to queue map")
    lines.expect("PlcIdx CPP Class : Queues")
    entries: dict[str, CppClass] = {}
    while lines.rows:
        row = lines.expect(r"(\d+) (\S+) : (.+)/")
        entry = CppClass(name=row[2], queues=[q.strip() for q in row[3].split("/")])
        add(entries, row[1], entry, row[0])
    return entries


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos queue stats"
    r" internal cpu policer",
    doc_template=(
        "show platform hardware fed <mode> qos queue stats internal cpu policer"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos queue"
    r" stats internal cpu policer",
    doc_template=(
        "show platform hardware fed switch <switch> qos queue stats internal"
        " cpu policer"
    ),
)
class ShowPlatformHardwareFedQosQueueStatsInternalCpuPolicerParser(
    BaseParser[
        ShowPlatformHardwareFedQosQueueStatsInternalCpuPolicerResult,
        "ShowPlatformHardwareFedQosQueueStatsInternalCpuPolicerResultWithNulls",
    ]
):
    """Parse FED QoS queue stats internal CPU policer output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareFedQosQueueStatsInternalCpuPolicerResult:
        """Read the reported QoS queue stats internal CPU policer data."""
        # These tables have a continuous rule, with no gaps between columns.
        policers = (10, 27, 43, 57)
        lines = report(
            output,
            columns={
                "QId PlcIdx Queue Name Enabled Rate Rate Drop(Bytes) Drop(Frames)": (
                    4,
                    11,
                    39,
                    47,
                    57,
                    66,
                    79,
                ),
                "Index Bytes Frames Bytes Frames": policers,
                "Second Level Policer Statistics": policers,
                "PlcIndex : PlcIndex rate rate": (9, 13, 44, 54),
                "QId PlcIdx PlcIdx Queue Name Enabled": (4, 12, 20, 48),
            },
        )
        queues = _queues(lines)
        policers = _policers(lines)
        lines.expect("Second Level Policer Statistics")
        result = ShowPlatformHardwareFedQosQueueStatsInternalCpuPolicerResult(
            queues=queues,
            policers=policers,
            second_level_policers=_policers(lines),
            settings=_settings(lines),
            second_level_config=_config(lines),
            cpp_classes=_classes(lines),
        )
        if not all(result.values()):
            raise ValueError("Missing CPU policer table data")
        return result
