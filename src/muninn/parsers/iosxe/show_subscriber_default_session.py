"""Parse IOS-XE show subscriber default-session output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._bng import columns
from ._cli import NUMBER, PLACEHOLDER
from ._fields import add
from ._l2vpn import match_columns
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_subscriber_default_session import (
        ShowSubscriberDefaultSessionResultWithNulls,
    )

SessionId = Annotated[str, SchemaDoc("Unique subscriber session ID.")]


class DefaultSession(TypedDict):
    """Interface and lite session count."""

    lite_sessions: NotRequired[int]
    interface: NotRequired[str]


class ShowSubscriberDefaultSessionResult(TypedDict):
    """Default subscriber sessions by UID."""

    sessions: dict[SessionId, DefaultSession]


@register(OS.CISCO_IOSXE, "show subscriber default-session")
class ShowSubscriberDefaultSessionParser(
    BaseParser[
        ShowSubscriberDefaultSessionResult,
        "ShowSubscriberDefaultSessionResultWithNulls",
    ]
):
    """Parse show subscriber default-session."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSubscriberDefaultSessionResult:
        """Read the reported entries."""
        lines = Lines(output, "show subscriber default-session")
        header = lines.expect(r"UID\s+Lite-sessions\s+Interface")[0]
        starts = [
            header.index(label) for label in ("UID", "Lite-sessions", "Interface")
        ]
        pattern = re.compile(
            rf"(\d+)\s+(?P<lite_sessions>{NUMBER})\s+"
            rf"(?P<interface>{INTERFACE_NAME}|{PLACEHOLDER})"
        )
        sessions: dict[str, DefaultSession] = {}
        while lines.rows:
            row = match_columns(pattern, lines.rows.popleft(), starts)
            entry = columns(row, numbers=("lite_sessions",), interfaces=("interface",))
            add(sessions, row[1], cast(DefaultSession, entry), row[0])
        if not sessions:
            raise ValueError("Missing default sessions")
        return ShowSubscriberDefaultSessionResult(sessions=sessions)
