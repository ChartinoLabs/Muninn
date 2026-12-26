"""Parse 'show configuration session summary' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert, lines, placeholder
from ._routing import MISSING
from ._tables import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_configuration_session_summary import (
        ShowConfigurationSessionSummaryResultWithNulls,
    )

SessionName = Annotated[str, SchemaDoc("Configuration session name.")]


class Session(TypedDict, total=False):
    """Owner and creation time from the session manager database."""

    session_owner: str
    creation_time: str


class ShowConfigurationSessionSummaryResult(TypedDict):
    """Configuration sessions and the reported active count."""

    sessions: dict[SessionName, Session]
    active_configuration_sessions: NotRequired[int]


_CREATED = rf"\d+:\d+:\d+ \S+ \S+ +\d+ \d+|{MISSING}"
_COUNT = re.compile(rf"Number of active configuration sessions = ({NUMBER})")


def _session(row: str, skip: int, owner_start: int) -> Session:
    tail = row[skip:].strip()
    session = Session()
    if match := re.fullmatch(rf"(?:({MISSING}|\S+)\s+)?({_CREATED})", tail):
        if match[1] and not placeholder(match[1]):
            session["session_owner"] = match[1]
        if not placeholder(match[2]):
            session["creation_time"] = match[2]
    elif re.fullmatch(r"\S+", tail) and row.index(tail, skip) == owner_start:
        session["session_owner"] = tail
    else:
        raise ValueError(f"Invalid configuration session: {row}")
    return session


def _sessions(rows: list[str], heading: str) -> dict[str, Session]:
    owner = heading.index("Session")
    created = heading.index("Creation")
    sessions: dict[str, Session] = {}
    source = iter(enumerate(rows))
    for index, raw in source:
        row = raw.strip()
        name = row.split()[0]
        skip = len(name)
        if (
            skip >= owner
            and name == row
            and index + 1 < len(rows)
            and rows[index + 1][0].isspace()
        ):
            _, row = next(source)
            skip = 0
        elif skip > owner and (
            name == row or len(row) - len(row[skip:].lstrip()) == created
        ):
            # The name fills its column and runs straight into the owner.
            name, skip = row[:owner], owner
        insert(sessions, name, _session(row, skip, owner), row)
    return sessions


@register(OS.CISCO_NXOS, "show configuration session summary")
class ShowConfigurationSessionSummaryParser(
    BaseParser[
        ShowConfigurationSessionSummaryResult,
        "ShowConfigurationSessionSummaryResultWithNulls",
    ]
):
    """Parse the session manager summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowConfigurationSessionSummaryResult:
        """Index each session by its name."""
        rows = list(lines(output, cls.command, keep_indent=True))
        if [" ".join(row.split()) for row in rows[:2]] != [
            "Session Manager Database:",
            "Name Session Owner Creation Time",
        ]:
            raise ValueError(f"Invalid session headings: {rows[:2]}")
        result = ShowConfigurationSessionSummaryResult(sessions={})
        for index, row in enumerate(rows[2:], start=2):
            if count := _COUNT.fullmatch(row.strip()):
                if index + 1 < len(rows):
                    raise ValueError(f"Row after session count: {rows[index + 1]}")
                if not placeholder(count[1]):
                    result["active_configuration_sessions"] = int(count[1])
                rows.pop()
                break
        result["sessions"] = _sessions(rows[2:], rows[1].strip())
        return result
