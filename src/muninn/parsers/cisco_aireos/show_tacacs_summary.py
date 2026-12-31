"""Parse 'show tacacs summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aaa import server_summary
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    ServerIndex,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_tacacs_summary import (
        ShowTacacsSummaryResultWithNulls,
    )


class FallbackTest(TypedDict, total=False):
    """Fallback probe settings."""

    interval_seconds: int


class Server(TypedDict, total=False):
    """Server settings for one function."""

    server_address: str
    port: int
    state: str
    timeout: int
    mgmt_timeout: int


class ShowTacacsSummaryResult(TypedDict, total=False):
    """TACACS settings and servers by function."""

    fallback_test: FallbackTest
    authentication_servers: dict[ServerIndex, Server]
    accounting_servers: dict[ServerIndex, Server]
    authorization_servers: dict[ServerIndex, Server]


_LABELS: dict[str, Field] = {}

_SECTIONS = {
    "Authentication Servers": "authentication_servers",
    "Accounting Servers": "accounting_servers",
    "Authorization Servers": "authorization_servers",
}
_FALLBACK: dict[str, Field] = {
    "Interval (in seconds)": ("interval_seconds", int),
}
_HEADER = "Idx Server Address Port State Tout MgmtTout"
_COLUMNS: tuple[Field, ...] = (
    "server_address",
    ("port", int),
    "state",
    ("timeout", int),
    ("mgmt_timeout", int),
)
_ROW = r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)"


@register(OS.CISCO_AIREOS, "show tacacs summary")
class ShowTacacsSummaryParser(
    BaseParser[ShowTacacsSummaryResult, "ShowTacacsSummaryResultWithNulls"]
):
    """Parse 'show tacacs summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowTacacsSummaryResult:
        """Read the fallback test and each server table independently."""
        result = server_summary(
            output,
            labels=_LABELS,
            fallback=_FALLBACK,
            titles=_SECTIONS,
            header=_HEADER,
            pattern=_ROW,
            columns=_COLUMNS,
        )
        return cast(ShowTacacsSummaryResult, result)
