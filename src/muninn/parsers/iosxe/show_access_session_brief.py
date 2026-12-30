"""Parse IOS-XE show access-session brief output."""

import re
from bisect import bisect_right
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.exceptions import EmptyOutputError
from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import (
    ClientMac,
    Lines,
    add_client,
    is_reported,
    seconds,
)
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_access_session_brief import (
        ShowAccessSessionBriefResultWithNulls,
    )


class BriefSession(TypedDict):
    """Authentication and authorization attributes as displayed."""

    authc: NotRequired[str]
    authz: NotRequired[str]
    fg: NotRequired[str]
    uptime_seconds: NotRequired[str | int]


class ShowAccessSessionBriefResult(TypedDict):
    """Access session summaries by interface and MAC address."""

    sessions: dict[InterfaceName, dict[ClientMac, BriefSession]]


_ROW = rf"({INTERFACE_NAME})\s*({MAC_ADDRESS})(\s+.*)?"


def _sparse_fields(row: str, fields: list[re.Match[str]]) -> tuple[str, str, str, str]:
    # Relative to the end of the MAC, fields begin at 2, 17, 41, and 46.
    # Use the midpoints to allow for small shifts in padding.
    columns = ["", "", "", ""]
    for field in fields:
        column = bisect_right((10, 30, 44), field.start())
        if columns[column]:
            raise ValueError(f"Invalid access session: {row}")
        columns[column] = field[0]
    return columns[0], columns[1], columns[2], columns[3]


def _session(row: re.Match[str]) -> BriefSession:
    # Anchor fields to the MAC, allowing for the one-space offset between
    # headings and data. Read whole tokens even when a missing flag shifts uptime.
    fields = list(re.finditer(r"\S+(?: \S+)*", row[3] or ""))
    if len(fields) == 4:
        authc, authz, fg, uptime = (field[0] for field in fields)
    else:
        authc, authz, fg, uptime = _sparse_fields(row[0], fields)
    entry = BriefSession()
    if is_reported(authc):
        entry["authc"] = authc
    if is_reported(authz):
        entry["authz"] = authz
    if is_reported(fg):
        entry["fg"] = fg
    if is_reported(uptime):
        entry["uptime_seconds"] = seconds(uptime)
    return entry


@register(OS.CISCO_IOSXE, "show access-session brief")
class ShowAccessSessionBriefParser(
    BaseParser[ShowAccessSessionBriefResult, "ShowAccessSessionBriefResultWithNulls"]
):
    """Parse show access-session brief on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowAccessSessionBriefResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        if lines.take("No sessions currently exist"):
            lines.finish()
            raise EmptyOutputError(OS.CISCO_IOSXE.value.name, cls.command)
        lines.expect(r"Interface\s+MAC Address\s+AuthC\s+AuthZ\s+Fg\s+Uptime")
        lines.expect("-+")
        result = ShowAccessSessionBriefResult(sessions={})
        while row := lines.client(_ROW):
            add_client(result["sessions"], row, _session(row))
        # The keys explain column abbreviations and are independent of the sessions.
        while lines.take(
            r"Key to (?:Authentication Attributes|Authorization Attributes|"
            r"Session Events Blocked Status Flags):"
        ):
            while lines.take(r"[A-Z]+:? - .+"):
                pass
        lines.finish()
        if not result["sessions"]:
            raise ValueError("No access sessions")
        return result
