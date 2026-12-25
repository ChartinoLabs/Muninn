"""Parse detailed IOS-XE NETCONF-YANG sessions."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import add, blocks, cli_lines, labeled_fields
from .show_netconf_yang_sessions import SessionId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_netconf_yang_sessions_detail import (
        ShowNetconfYangSessionsDetailResultWithNulls,
    )


class SessionDetail(TypedDict):
    """Session origin, login time, lock, and RPC counters."""

    transport: NotRequired[str]
    username: NotRequired[str]
    source_host: NotRequired[str]
    login_time: NotRequired[str]
    in_rpcs: NotRequired[int]
    in_bad_rpcs: NotRequired[int]
    out_rpc_errors: NotRequired[int]
    out_notifications: NotRequired[int]
    global_lock: NotRequired[str]


class ShowNetconfYangSessionsDetailResult(TypedDict):
    """Session count and details by session ID."""

    session_count: NotRequired[int]
    sessions: dict[SessionId, SessionDetail]


_LABELS = {
    label: label.replace("-", "_")
    for label in (
        "transport",
        "username",
        "source-host",
        "login-time",
        "in-rpcs",
        "in-bad-rpcs",
        "out-rpc-errors",
        "out-notifications",
        "global-lock",
    )
}
_COUNTERS = {"in_rpcs", "in_bad_rpcs", "out_rpc_errors", "out_notifications"}


@register(OS.CISCO_IOSXE, "show netconf-yang sessions detail")
class ShowNetconfYangSessionsDetailParser(
    BaseParser[
        ShowNetconfYangSessionsDetailResult,
        "ShowNetconfYangSessionsDetailResultWithNulls",
    ]
):
    """Parse detailed IOS-XE NETCONF-YANG sessions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNetconfYangSessionsDetailResult:
        """Use the reported count independently of the number of session blocks."""
        lines = cli_lines(output)
        while lines and re.fullmatch(r"[RCS]: Global-lock on \S+ datastore", lines[0]):
            lines.pop(0)
        result = ShowNetconfYangSessionsDetailResult(sessions={})
        if lines and (
            count := re.fullmatch(rf"Number of sessions\s*:\s*({NUMBER})", lines[0])
        ):
            if count[1].isdecimal():
                result["session_count"] = int(count[1])
            lines.pop(0)
        for header, body in blocks(lines, r"session-id\s*:\s*(\d+)"):
            fields = labeled_fields(body, _LABELS, _COUNTERS)
            if not fields:
                raise ValueError(f"Empty session: {header[0]}")
            add(result["sessions"], header[1], cast(SessionDetail, fields), header[0])
        if not result["sessions"] and result.get("session_count") != 0:
            raise ValueError("Missing NETCONF sessions")
        return result
