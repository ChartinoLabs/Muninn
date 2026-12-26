"""Parse Cisco ASA ``show logging``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_logging import ShowLoggingResultWithNulls


class LoggingSetting(TypedDict, total=False):
    """Status or severity and counters for one logging option."""

    status: str
    level: str
    facility: int
    messages_logged: int


class LogHost(TypedDict):
    """Remote log destination."""

    interface: str
    protocol: str
    tx: NotRequired[int]
    errors: NotRequired[int]
    dropped: NotRequired[int]


class LogEntry(TypedDict):
    """An event in the logging buffer."""

    timestamp: NotRequired[str]
    device_id: NotRequired[str]
    severity: int
    message_id: str
    message: str


class ShowLoggingResult(TypedDict, total=False):
    """Logging configuration, counters, and ordered events."""

    facility: int
    settings: dict[
        Annotated[str, SchemaDoc("Logging setting or destination name.")],
        LoggingSetting,
    ]
    hosts: dict[Annotated[str, SchemaDoc("Syslog server address.")], LogHost]
    global_tcp_syslog_stats: dict[
        Annotated[str, SchemaDoc("TCP syslog counter name.")], int
    ]
    messages: list[LogEntry]


_EVENT = re.compile(
    r"(?:(?P<timestamp>\w+ \d+ \d+ \d+:\d+:\d+))?"
    r"(?:\s*(?P<device_id>[^:\s]+))?\s*(?::\s*)?%ASA-(\d+)-(\d+): (.+)"
)
_HOST = re.compile(
    rf"Logging to (\S+) (\S+), (\S+) TX:\s*({NUMBER}) errors:\s*({NUMBER})"
    rf"\s+dropped:\s*({NUMBER})"
)
_LEVEL = re.compile(
    rf"level (\S+),(?: facility ({NUMBER}),)? ({NUMBER}) messages logged"
)


def _host(result: ShowLoggingResult, m: re.Match[str]) -> None:
    hosts = result.setdefault("hosts", {})
    if m[2] in hosts:
        raise ValueError(f"Repeated server: {m[0]}")
    host = hosts[m[2]] = LogHost(
        interface=canonical_interface_name(m[1], os=OS.CISCO_ASA), protocol=m[3]
    )
    cast(dict, host).update(counters(("tx", "errors", "dropped"), m[4], m[5], m[6]))


def _event(m: re.Match[str]) -> LogEntry:
    event = LogEntry(severity=int(m[3]), message_id=m[4], message=m[5])
    if m[1]:
        event["timestamp"] = m[1]
    if m[2]:
        event["device_id"] = m[2]
    return event


def _setting(result: ShowLoggingResult, line: str) -> None:
    m = re.fullmatch(r"(.+? logging|Device ID): (.+)", line)
    if not m or m[1] in result.get("settings", {}):
        raise ValueError(f"Invalid logging row: {line}")
    setting = LoggingSetting()
    if level := _LEVEL.fullmatch(m[2]):
        setting["level"] = level[1]
        cast(dict, setting).update(
            counters(("facility", "messages_logged"), level[2], level[3])
        )
    elif m[2].startswith("level "):
        raise ValueError(f"Invalid logging level: {line}")
    else:
        setting["status"] = m[2]
    result.setdefault("settings", {})[m[1]] = setting


def _stats(result: ShowLoggingResult, line: str) -> None:
    stats = result["global_tcp_syslog_stats"]
    for pair in line.split(", "):
        if not (m := re.fullmatch(rf"(\w+): ({NUMBER})", pair)) or m[1] in stats:
            raise ValueError(f"Invalid TCP statistic: {line}")
        if not is_unset(m[2]):
            stats[m[1]] = int(m[2])


@register(OS.CISCO_ASA, "show logging")
class ShowLoggingParser(BaseParser[ShowLoggingResult, "ShowLoggingResultWithNulls"]):
    """Parser for Cisco ASA ``show logging``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LOGGING})

    @classmethod
    def parse(cls, output: str) -> ShowLoggingResult:
        """Parse ``show logging`` CLI output."""
        result = ShowLoggingResult()
        for line in cli_lines(output):
            if m := _EVENT.fullmatch(line):
                result.setdefault("messages", []).append(_event(m))
            elif m := _HOST.fullmatch(line):
                _host(result, m)
            elif m := re.fullmatch(r"Facility: (\d+)", line):
                if "facility" in result:
                    raise ValueError(f"Repeated facility: {line}")
                result["facility"] = int(m[1])
            elif line == "Global TCP syslog stats::":
                if "global_tcp_syslog_stats" in result:
                    raise ValueError(f"Repeated section: {line}")
                result["global_tcp_syslog_stats"] = {}
            elif "global_tcp_syslog_stats" in result and re.match(r"[A-Z_]+:", line):
                _stats(result, line)
            else:
                _setting(result, line)
        if not result:
            raise ValueError("Missing logging data")
        return result
