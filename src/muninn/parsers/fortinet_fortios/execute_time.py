"""Parse Fortinet FortiOS 'execute time' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import labeled_fields
from muninn.parsers.fortinet_fortios._fortios_fields import lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.execute_time import ExecuteTimeResultWithNulls


class ExecuteTimeResult(TypedDict):
    """Local time and NTP synchronization history."""

    current_time: str
    last_ntp_sync: NotRequired[str]


@register(OS.FORTINET_FORTIOS, "execute time")
class ExecuteTimeParser(BaseParser[ExecuteTimeResult, "ExecuteTimeResultWithNulls"]):
    """Parse 'execute time'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ExecuteTimeResult:
        """Read the current time and last NTP synchronization."""
        values = labeled_fields(lines(output), {"current time is", "last ntp sync"})
        if not re.fullmatch(r"\d\d:\d\d:\d\d", values.get("current time is", "")):
            raise ValueError(f"Invalid or missing current time: {output}")
        result = ExecuteTimeResult(current_time=values["current time is"])
        if "last ntp sync" in values:
            result["last_ntp_sync"] = values["last ntp sync"]
        return result
