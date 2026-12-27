"""Parse 'user active print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._print_rows import entry
from ._print_table import table_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.user_active_print import (
        UserActivePrintResultWithNulls,
    )


class Session(TypedDict):
    """Login time, account, source address, and access method."""

    flags: NotRequired[list[str]]
    when: str
    name: str
    address: NotRequired[str]
    via: str


class UserActivePrintResult(TypedDict):
    """Active sessions, which can share both account and source address."""

    sessions: list[Session]


@register(OS.MIKROTIK_ROUTEROS, "user active print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "user active print")
class UserActivePrintParser(
    BaseParser[UserActivePrintResult, "UserActivePrintResultWithNulls"]
):
    """Read active user sessions in printed order."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA, ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> UserActivePrintResult:
        """Parse 'user active print' output."""
        rows = table_rows(output, "# WHEN NAME ADDRESS VIA")
        sessions = [entry(Session, values, line) for line, values in rows]
        if not sessions:
            raise ValueError("No active sessions found")
        return {"sessions": sessions}
