"""Parser for 'show users' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_users import ShowUsersResultWithNulls

LineName = Annotated[str, SchemaDoc("Terminal line name, such as `vty0`.")]


class UserSession(TypedDict):
    """Schema for one logged-in session."""

    active: Annotated[
        bool, SchemaDoc("Whether an asterisk marks this as the current session.")
    ]
    user: str
    service: str
    connections: int
    idle: str
    location: NotRequired[str]


class ShowUsersResult(TypedDict):
    """Schema for 'show users' parsed output."""

    current_line: NotRequired[str]
    current_user: NotRequired[str]
    current_service: NotRequired[str]
    lines: dict[LineName, UserSession]


@register(OS.CISCO_IOSXR, "show users")
class ShowUsersParser(BaseParser[ShowUsersResult, "ShowUsersResultWithNulls"]):
    """Parser for 'show users' on Cisco IOS-XR.

    Parses the session table keyed by line (``con0``, ``vty0``, ...). The
    session marked ``*`` is the one running the command; its line, user and
    service are also returned at the top level.

    Example output::

           Line            User                 Service  Conns   Idle        Location
        *  vty0            admin                ssh          0  00:00:06     192.0.2.8
           con0            admin                hardware     0  1d02h
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    _ROW_PATTERN = re.compile(
        r"^(?P<active>\*)?\s*(?P<line>[a-z]+\d+\S*)\s+(?P<user>\S+)\s+"
        r"(?P<service>\S+)\s+(?P<conns>\d+)\s+(?P<idle>\S+)"
        r"(?:\s+(?P<location>\S+))?\s*$"
    )

    @classmethod
    def parse(cls, output: str) -> ShowUsersResult:
        """Parse 'show users' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Sessions keyed by line, plus the session running the command.

        Raises:
            ValueError: If no session rows are found.
        """
        result: ShowUsersResult = {"lines": {}}

        for line in output.splitlines():
            row = cls._ROW_PATTERN.match(line.strip())
            if not row:
                continue
            session: UserSession = {
                "active": row.group("active") is not None,
                "user": row.group("user"),
                "service": row.group("service"),
                "connections": int(row.group("conns")),
                "idle": row.group("idle"),
            }
            if row.group("location"):
                session["location"] = row.group("location")
            result["lines"][row.group("line")] = session
            if session["active"]:
                result["current_line"] = row.group("line")
                result["current_user"] = session["user"]
                result["current_service"] = session["service"]

        if not result["lines"]:
            msg = "No user sessions found in output"
            raise ValueError(msg)

        return result
