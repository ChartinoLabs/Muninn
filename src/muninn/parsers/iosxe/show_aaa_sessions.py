"""Parse IOS-XE show aaa sessions output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_aaa_sessions import ShowAaaSessionsResultWithNulls

SessionId = Annotated[str, SchemaDoc("AAA session ID.")]


class AaaSession(TypedDict):
    """Details of one AAA session."""

    unique_id: NotRequired[str]
    user_name: NotRequired[str]
    ip_address: NotRequired[str]
    idle_time: NotRequired[str | int]
    ct_call_handle: NotRequired[int]


class ShowAaaSessionsResult(TypedDict):
    """Current sessions and the cumulative total since reload."""

    total_sessions_since_last_reload: NotRequired[int]
    sessions: dict[SessionId, AaaSession]


def _session(lines: Lines) -> AaaSession:
    entry = AaaSession()
    if uid := lines.value(r"Unique Id:\s*(\S+)"):
        entry["unique_id"] = uid
    if user := lines.value(r"User Name:\s*(.+)"):
        if user != "*not available*":
            entry["user_name"] = user
    if address := lines.value(r"IP Address:\s*(\S+)"):
        entry["ip_address"] = address
    if idle := lines.value(r"Idle Time:\s*(.+)"):
        entry["idle_time"] = int(idle) if idle.isdecimal() else idle
    if (handle := lines.number(r"CT Call Handle:\s*(.+)")) is not None:
        entry["ct_call_handle"] = handle
    return entry


@register(OS.CISCO_IOSXE, "show aaa sessions")
class ShowAaaSessionsParser(
    BaseParser[ShowAaaSessionsResult, "ShowAaaSessionsResultWithNulls"]
):
    """Parse show aaa sessions on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowAaaSessionsResult:
        """Read the CLI output."""
        lines = Lines(output, r"sh(?:ow)? aaa sessions")
        result = ShowAaaSessionsResult(sessions={})
        if (
            total := lines.number(r"Total sessions since last reload:\s*(.+)")
        ) is not None:
            result["total_sessions_since_last_reload"] = total
        while lines.next_line:
            session = lines.expect(r"Session Id:\s*(\S+)")
            if session[1] in result["sessions"]:
                raise ValueError(f"Duplicate AAA session: {session[0]}")
            result["sessions"][session[1]] = _session(lines)
        if not result["sessions"]:
            raise ValueError("No AAA sessions")
        return result
