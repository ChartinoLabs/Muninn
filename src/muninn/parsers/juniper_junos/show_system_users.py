"""Parse Junos 'show system users' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    NUMBER,
    PLACEHOLDER,
    insert,
    match_row,
    output_lines,
    table_rows,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_system_users import (
        ShowSystemUsersResultWithNulls,
    )


Terminal = Annotated[str, SchemaDoc("Session terminal (TTY).")]


class UptimeSummary(TypedDict):
    """Uptime and load averages from show system users."""

    summary_time: str
    uptime: str
    users: NotRequired[int]
    load_average_1m: NotRequired[float]
    load_average_5m: NotRequired[float]
    load_average_15m: NotRequired[float]


_LOAD = rf"(\d+\.\d+|{PLACEHOLDER})"
_UPTIME = re.compile(
    rf"(\d+:\d{{2}}[AP]M)\s+up\s+(.+?),\s+({NUMBER})\s+users?,"
    rf"\s+load averages?:\s+{_LOAD},\s+{_LOAD},\s+{_LOAD}"
)


def _uptime_summary(line: str) -> UptimeSummary:
    """Read the local clock, uptime, user count, and load averages."""
    row = match_row(_UPTIME, line)
    result = UptimeSummary(summary_time=row[1], uptime=row[2])
    if populated(row[3]):
        result["users"] = int(row[3])
    if populated(row[4]):
        result["load_average_1m"] = float(row[4])
    if populated(row[5]):
        result["load_average_5m"] = float(row[5])
    if populated(row[6]):
        result["load_average_15m"] = float(row[6])
    return result


class Session(TypedDict):
    """User session on a terminal."""

    user: str
    from_address: NotRequired[str]
    login: str
    idle: NotRequired[str]
    what: NotRequired[str]


class ShowSystemUsersResult(UptimeSummary):
    """Uptime summary and sessions by terminal."""

    sessions: dict[Terminal, Session]


# A blank FROM spans the entire source column. IDLE is right aligned,
# with up to six spaces before its value and a space before WHAT.
_SESSION = re.compile(
    r"(\S+)\s+(\S+)(?:\s{1,16}(\S+))?\s+(\S+)(?:\s{1,6}(\S+))?(?:\s+(.+))?"
)


@register(OS.JUNIPER_JUNOS, "show system users")
class ShowSystemUsersParser(
    BaseParser[ShowSystemUsersResult, "ShowSystemUsersResultWithNulls"]
):
    """Parse logged-in Junos users."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemUsersResult:
        """Keep separate terminals for concurrent logins by the same user."""
        lines = output_lines(output, cls.command)
        result = ShowSystemUsersResult(**_uptime_summary(lines[0]), sessions={})
        for line in table_rows(lines[1:], "USER TTY FROM LOGIN@ IDLE WHAT"):
            row = match_row(_SESSION, line)
            if not row[3] and row.start(4) < lines[1].index("LOGIN@"):
                raise ValueError(f"Invalid session: {line}")
            user, tty, source, login, idle, what = row.groups()
            entry = Session(user=user, login=login)
            if populated(what):
                entry["what"] = what
            if populated(source):
                entry["from_address"] = source
            if populated(idle):
                entry["idle"] = idle
            insert(result["sessions"], tty, entry, line)
        return result
