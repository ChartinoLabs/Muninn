"""Parse IOS-XE virtual terminal settings."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_line_vty import ShowLineVtyResultWithNulls


class ShowLineVtyResult(TypedDict, total=False):
    """Configured timeout, session and transport settings for one VTY."""

    exec_timeout: str
    session_timeout: str
    login_timeout: str
    session_limit: str
    input_transports: list[str]
    output_transports: list[str]
    preferred_transport: str


_TRANSPORT = re.compile(r"Allowed (input|output) transports? (?:are|is) (.+)\.")
_TIMEOUTS = re.compile(r"Timeouts:\s+Idle EXEC\s+Idle Session[^\n]*\n\s*(\S+)\s+(\S+)")


@register(OS.CISCO_IOSXE, r"show line vty (?P<line>\d+)")
@register(OS.CISCO_IOSXE, r"show line (?P<line>\d+)")
class ShowLineVtyParser(BaseParser[ShowLineVtyResult, "ShowLineVtyResultWithNulls"]):
    """Read settings without retaining the active session's terminal state."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLineVtyResult:
        """Parse the detail section of one virtual terminal."""
        result: ShowLineVtyResult = {}
        if timers := _TIMEOUTS.search(output):
            result["exec_timeout"], result["session_timeout"] = timers.groups()
        if login := re.search(r"Login-sequence User Response\s+(\S+)", output):
            result["login_timeout"] = login[1]
        if limit := re.search(r"Session limit is (.+)\.", output):
            result["session_limit"] = limit[1]
        for match in _TRANSPORT.finditer(output):
            transports = match[2].split()
            if match[1] == "input":
                result["input_transports"] = transports
            else:
                result["output_transports"] = transports
        if preferred := re.search(r"Preferred transport is (.+)\.", output):
            result["preferred_transport"] = preferred[1]
        if not result:
            raise ValueError("Missing VTY settings")
        return result
