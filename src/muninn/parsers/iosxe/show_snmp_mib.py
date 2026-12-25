"""Parse the IOS-XE SNMP MIB object listing."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import cli_lines, is_placeholder
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_snmp_mib import ShowSnmpMibResultWithNulls


class CpuLoad(TypedDict, total=False):
    """Reported CPU percentages, excluding unavailable readings."""

    five_seconds_percent: int
    five_seconds_interrupt_percent: int
    one_minute_percent: int
    five_minutes_percent: int


class ShowSnmpMibResult(TypedDict):
    """MIB names in display order, including repeated object identifiers."""

    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    time: NotRequired[str]
    objects: list[str]


_OBJECT = re.compile(r"(?:[A-Za-z0-9-]+::)?[A-Za-z][A-Za-z0-9-]*(?:\.\d+)*")
_PERCENT = rf"(?:\d+%|{PLACEHOLDER}%?)"
_LOAD = re.compile(
    rf"Load for five secs:\s*(?P<five_seconds_percent>{_PERCENT})/"
    rf"(?P<five_seconds_interrupt_percent>{_PERCENT});\s*"
    rf"one minute:\s*(?P<one_minute_percent>{_PERCENT});\s*"
    rf"five minutes:\s*(?P<five_minutes_percent>{_PERCENT})"
)


@register(OS.CISCO_IOSXE, "show snmp mib")
class ShowSnmpMibParser(BaseParser[ShowSnmpMibResult, "ShowSnmpMibResultWithNulls"]):
    """Parse 'show snmp mib'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpMibResult:
        """Keep module prefixes and numeric suffixes with each object name."""
        lines = cli_lines(output)
        result = ShowSnmpMibResult(objects=lines)
        if lines and lines[0].startswith("Load for "):
            if not (match := _LOAD.fullmatch(lines[0])):
                raise ValueError(f"Invalid CPU load: {lines[0]}")
            load = {
                key: int(value[:-1])
                for key, value in match.groupdict().items()
                if value[:-1].isdecimal()
            }
            result["load"] = cast(CpuLoad, load)
            lines.pop(0)
        if lines and lines[0].startswith("Time source is "):
            source, _, time = (
                lines.pop(0).removeprefix("Time source is ").partition(", ")
            )
            if not is_placeholder(source):
                result["time_source"] = source
            if not is_placeholder(time):
                result["time"] = time
        for line in lines:
            if not _OBJECT.fullmatch(line):
                raise ValueError(f"Invalid MIB object: {line}")
        if not lines:
            raise ValueError("Missing MIB objects")
        return result
