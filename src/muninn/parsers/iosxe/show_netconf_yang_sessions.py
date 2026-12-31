"""Parser for 'show netconf-yang sessions' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_netconf_yang_sessions import (
        ShowNetconfYangSessionsResultWithNulls,
    )


SessionId = Annotated[str, SchemaDoc("NETCONF session ID.")]


class NetconfYangSessionEntry(TypedDict):
    """One NETCONF-YANG management session (outer key is ``session_id``)."""

    transport: str
    username: str
    source_host: str
    global_lock: NotRequired[str]


class ShowNetconfYangSessionsResult(TypedDict):
    """Schema for 'show netconf-yang sessions' parsed output."""

    session_count: NotRequired[int]
    sessions: dict[SessionId, NetconfYangSessionEntry]


_SESSION_COUNT_PATTERN = re.compile(
    r"^Number of sessions\s*:\s*(?P<count>\d+)\s*$",
    re.IGNORECASE,
)

_SESSION_ROW_PATTERN = re.compile(
    r"^(?P<id>\d+)\s+"
    r"(?P<transport>\S+)\s+"
    r"(?P<username>\S+)\s+"
    r"(?P<source>\S+)\s+"
    r"(?P<lock>\S+)\s*$"
)


@register(OS.CISCO_IOSXE, "show netconf-yang sessions")
class ShowNetconfYangSessionsParser(
    BaseParser[ShowNetconfYangSessionsResult, "ShowNetconfYangSessionsResultWithNulls"]
):
    """Parser for 'show netconf-yang sessions' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNetconfYangSessionsResult:
        """Parse 'show netconf-yang sessions' output.

        Args:
            output: Raw CLI output from 'show netconf-yang sessions'.

        Returns:
            The printed session count and sessions keyed by session id.
        """
        session_count: int | None = None
        sessions: dict[str, NetconfYangSessionEntry] = {}

        for raw in output.splitlines():
            line = raw.strip()
            if not line:
                continue

            count_match = _SESSION_COUNT_PATTERN.match(line)
            if count_match:
                session_count = int(count_match.group("count"))
                continue

            if line.startswith("-") or "session-id" in line.lower():
                continue

            row_match = _SESSION_ROW_PATTERN.match(line)
            if row_match:
                sid = row_match.group("id")
                if sid in sessions:
                    raise ValueError("Duplicate NETCONF session ID")
                sessions[sid] = {
                    "transport": row_match.group("transport"),
                    "username": row_match.group("username"),
                    "source_host": row_match.group("source"),
                }
                if (lock := row_match.group("lock")) != "None":
                    sessions[sid]["global_lock"] = lock

        if not sessions and session_count != 0:
            raise ValueError("Missing NETCONF session rows")
        result = ShowNetconfYangSessionsResult(sessions=sessions)
        if session_count is not None:
            result["session_count"] = session_count
        return result
