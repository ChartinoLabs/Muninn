"""Parse ``show aaa users last-login`` on Cisco SD-WAN controllers (Viptela OS)."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.viptela._common import tables
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_aaa_users_last_login import (
        ShowAaaUsersLastLoginResultWithNulls,
    )

UserName = Annotated[str, SchemaDoc("Local user name.")]


class LastLogin(TypedDict):
    """When a user last logged in, or ``never``."""

    last_login: str


class ShowAaaUsersLastLoginResult(TypedDict):
    """Last login of each local user, keyed by name."""

    users: dict[UserName, LastLogin]


@register(OS.CISCO_VIPTELA, "show aaa users last-login")
class ShowAaaUsersLastLoginParser(
    BaseParser[ShowAaaUsersLastLoginResult, "ShowAaaUsersLastLoginResultWithNulls"]
):
    """Read the NAME / LAST LOGIN table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowAaaUsersLastLoginResult:
        """One row per user."""
        users = {
            row[0]: LastLogin(last_login=row[1])
            for header, rows in tables(output)
            if "LAST LOGIN" in header
            for row in rows
            if len(row) == 2
        }
        if not users:
            raise ValueError("No users in the output")
        return ShowAaaUsersLastLoginResult(users=users)
