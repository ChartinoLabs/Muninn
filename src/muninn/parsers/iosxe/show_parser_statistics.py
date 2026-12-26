"""Parse show parser statistics on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import number_fields
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, is_reported
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_parser_statistics import (
        ShowParserStatisticsResultWithNulls,
    )


class SlowCommand(TypedDict):
    """Timed command invocation."""

    function: str
    time_ms: NotRequired[int]
    command: str
    when: NotRequired[str]


class ShowParserStatisticsResult(TypedDict):
    """Parser timings, cache counters, and slow commands."""

    last_configuration_commands: NotRequired[int]
    last_configuration_time_ms: NotRequired[int]
    cache_state: str
    cache_hits: NotRequired[int]
    cache_misses: NotRequired[int]
    active_startup_time: NotRequired[int]
    standby_startup_time: NotRequired[int]
    copy_to_running_config_time: NotRequired[int]
    bulksync_time: NotRequired[int]
    top: int
    slowest_commands: list[SlowCommand]
    bootup_hits: NotRequired[int]
    bootup_misses: NotRequired[int]
    bootup_clear_parser_cache: NotRequired[int]


def _slow_commands(lines: Lines) -> list[SlowCommand]:
    header = lines.expect(r"Function\s+Time \(ms\)\s+Command(?:\s+(When))?")
    suffix = rf"(?:\s+(\d+/\d+/\d+ [\d:.]+ \S+|{PLACEHOLDER}))?" if header[1] else ""
    commands = []
    while row := lines.take(r"(0x[\da-fA-F]+)\s+" + NUMBER + r"\s+(.+?)" + suffix):
        entry = SlowCommand(function=row[1], command=row[3])
        if row[2]:
            entry["time_ms"] = int(row[2])
        if header[1] and row[4] and is_reported(row[4]):
            entry["when"] = row[4]
        commands.append(entry)
    return commands


@register(OS.CISCO_IOSXE, "show parser statistics")
class ShowParserStatisticsParser(
    BaseParser[ShowParserStatisticsResult, "ShowParserStatisticsResultWithNulls"]
):
    """Parse show parser statistics on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowParserStatisticsResult:
        """Keep slow commands in printed order, including repeated invocations."""
        lines = Lines(output, cls.command)
        last = lines.expect(
            rf"Last configuration file parsed: Number of Commands: {NUMBER}"
            rf", Time: {NUMBER} ms"
        )
        cache = lines.expect(rf"Parser cache: (.+), {NUMBER} hits, {NUMBER} misses")
        fields: dict[str, object] = {"cache_state": cache[1]}
        fields.update(
            number_fields(
                last, "last_configuration_commands", "last_configuration_time_ms"
            )
        )
        if cache[2]:
            fields["cache_hits"] = int(cache[2])
        if cache[3]:
            fields["cache_misses"] = int(cache[3])
        for label, key in (
            ("Active startup time", "active_startup_time"),
            ("Standby startup time", "standby_startup_time"),
            ("Copy to running-config time", "copy_to_running_config_time"),
            ("Bulksync time", "bulksync_time"),
        ):
            if row := lines.take(label + r":\s*" + NUMBER):
                fields.update(number_fields(row, key))
        fields["top"] = int(lines.expect(r"Top (\d+) slowest command:")[1])
        fields["slowest_commands"] = _slow_commands(lines)
        if lines.take("Parser last bootup cache hits:"):
            for label, key in (
                ("Bootup hits", "bootup_hits"),
                ("Bootup misses", "bootup_misses"),
                ("Bootup clear parser cache", "bootup_clear_parser_cache"),
            ):
                if row := lines.take(label + r":\s*" + NUMBER):
                    fields.update(number_fields(row, key))
        result = cast(ShowParserStatisticsResult, fields)
        lines.finish()
        return result
