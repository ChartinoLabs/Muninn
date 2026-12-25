"""Parse NX-OS 'show candidate summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._tables import fields, insert, present, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_candidate_summary import (
        ShowCandidateSummaryResultWithNulls,
    )


SessionName = Annotated[str, SchemaDoc("Configuration session name.")]


class Session(TypedDict, total=False):
    """Session creation, last action, and commit details when present."""

    created_timestamp: str
    created_user: str
    current_last_user: str
    last_action_timestamp: str
    last_action_terminal: str
    session_state: str
    commit_id: str
    commit_description: str


class ShowCandidateSummaryResult(TypedDict):
    """Candidate configuration sessions."""

    sessions: dict[SessionName, Session]


_FIELDS = (
    r"Created User *: *(?P<created_user>.*)",
    r"Current/Last user *: *(?P<current_last_user>.*)",
    r"Last Action Timestamp *: *(?P<last_action_timestamp>.*)",
    r"Last Action Terminal *: *(?P<last_action_terminal>.*)",
    r"Session State *: *(?P<session_state>.*)",
    r"commit ID *: *(?P<commit_id>.*)",
    r"commit Description *: *(?P<commit_description>.*)",
)


@register(OS.CISCO_NXOS, "show candidate summary")
@register(OS.CISCO_NXOS, "show candidate summary committed")
@register(OS.CISCO_NXOS, "show candidate summary pending")
class ShowCandidateSummaryParser(
    BaseParser[ShowCandidateSummaryResult, "ShowCandidateSummaryResultWithNulls"]
):
    """Parse show candidate summary on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCandidateSummaryResult:
        """Parse the CLI output."""
        sessions: dict[str, Session] = {}
        timestamp = None
        entry = None
        for raw in raw_lines(output):
            row = raw.strip()
            if created := re.fullmatch(r"Created Timestamp *: *(.*)", row):
                if timestamp is not None:
                    raise ValueError(f"Missing candidate session name before {row}")
                timestamp = created[1]
                entry = None
            elif name := re.fullmatch(r"Session Name *: *(.+)", row):
                entry = insert(sessions, name[1], Session())
                if timestamp and present(timestamp):
                    entry["created_timestamp"] = timestamp
                timestamp = None
            elif entry is None or not fields(row, _FIELDS, entry, set()):
                raise ValueError(f"Invalid candidate summary: {row}")
        if timestamp is not None or not sessions:
            raise ValueError(f"Missing candidate session name after {timestamp}")
        return {"sessions": sessions}
