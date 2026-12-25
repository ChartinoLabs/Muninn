"""Parse NX-OS 'show users' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_users import ShowUsersResultWithNulls

LineName = Annotated[str, SchemaDoc("Terminal line name, such as pts/0.")]


class UserEntry(TypedDict):
    """One login session."""

    name: str
    time: str
    idle: NotRequired[str]
    pid: NotRequired[int]
    comment: NotRequired[str]
    active: NotRequired[bool]


class ShowUsersResult(TypedDict):
    """Login sessions by terminal line."""

    lines: dict[LineName, UserEntry]


_SESSION = re.compile(r"(\S+)\s+(\S+)\s+(\S+\s+\d+\s+\d+:\d+)(.*)")


def _session(match: re.Match[str]) -> UserEntry:
    session: UserEntry = {"name": match[1], "time": match[3]}
    # The IDLE and PID cells start just after TIME and end before COMMENT.
    tail = match[4]
    idle = tail[:10].strip()
    pid, _, comment = (
        tail[10:].strip().partition(" ") if tail[10:18].strip() else ("", "", tail[18:])
    )
    comment = comment.strip()
    if not placeholder(idle):
        session["idle"] = idle
    if not placeholder(pid):
        if not pid.isdecimal():
            raise ValueError(f"Invalid login PID: {match[0]}")
        session["pid"] = int(pid)
    if comment == "*" or comment.endswith(" *"):
        session["active"] = True
        comment = comment[:-1].rstrip()
    if not placeholder(comment):
        session["comment"] = comment
    return session


@register(OS.CISCO_NXOS, "show users")
class ShowUsersParser(BaseParser[ShowUsersResult, "ShowUsersResultWithNulls"]):
    """Parse 'show users'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM, ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowUsersResult:
        """Read the CLI output."""
        sessions: dict[str, UserEntry] = {}
        for line in lines(output, r"show users"):
            if " ".join(line.split()) == "NAME LINE TIME IDLE PID COMMENT":
                continue
            match = _SESSION.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid login session: {line}")
            insert(sessions, match[2], _session(match), line)
        if not sessions:
            raise ValueError("No user sessions found")
        return {"lines": sessions}
