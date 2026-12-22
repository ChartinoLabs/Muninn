"""Parse IOS-XR show ssh history."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ssh_history import HistoryWithNulls

SessionId = Annotated[str, SchemaDoc("SSH session ID.")]
ChannelId = Annotated[str, SchemaDoc("SSH channel ID.")]


class Channel(TypedDict):
    """SSH channel details."""

    pty: str
    location: str
    user_id: str
    host: str
    version: str
    authentication: str
    connection_type: str


class History(TypedDict):
    """Channels by direction, then by session and channel ID."""

    incoming: NotRequired[dict[SessionId, dict[ChannelId, Channel]]]
    outgoing: NotRequired[dict[SessionId, dict[ChannelId, Channel]]]


def _add_channel(sessions: dict[str, dict[str, Channel]], line: str) -> None:
    """Store one channel under the current session direction."""
    sid, chan, pty, location, user, host, version, auth, kind = line.split()
    channels = sessions.setdefault(sid, {})
    if chan in channels or not chan.isdigit():
        raise ValueError(f"Invalid or duplicate channel: {line}")
    channels[chan] = Channel(
        pty=pty,
        location=location,
        user_id=user,
        host=host,
        version=version,
        authentication=auth,
        connection_type=kind,
    )


@register(OS.CISCO_IOSXR, "show ssh history")
class ShowSshHistoryParser(BaseParser[History, "HistoryWithNulls"]):
    """Parse show ssh history."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> History:
        """Read IOS-XR ssh history output."""
        result = History()
        sessions: dict[str, dict[str, Channel]] | None = None
        header = False
        output = re.sub(
            r"(?m)^([ \t]*\d+(?:[ \t]+\S+){4}[ \t]+[\da-fA-F]*:[\da-fA-F:]+)"
            r"[ \t]*\r?\n[ \t]+",
            r"\1 ",
            output,
        )
        for line in output.splitlines():
            if line.split()[:3] == ["id", "chan", "pty"]:
                header = True
            elif line.strip().lower() == "outgoing sessions":
                sessions = result.setdefault("outgoing", {})
            elif line.strip().lower() == "incoming sessions":
                sessions = result.setdefault("incoming", {})
            elif line.strip().lower().endswith(" sessions"):
                sessions = None
            elif header and re.match(r"\s*\d+(?:\s|$)", line):
                if sessions is None:
                    raise ValueError("SSH history row before direction heading")
                _add_channel(sessions, line)
        if not header:
            raise ValueError("Missing SSH history")
        if not result:
            raise ValueError("Missing SSH history direction heading")
        return result
