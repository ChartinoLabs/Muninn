"""Parse ``show aaa users`` on Cisco SD-WAN controllers (Viptela OS)."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.viptela._common import tables
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_aaa_users import ShowAaaUsersResultWithNulls

UserName = Annotated[str, SchemaDoc("Local user name.")]


class AaaUser(TypedDict):
    """One local user account."""

    groups: list[str]
    auth_type: str
    status: str
    last_login: str
    password_expiry: str


class ShowAaaUsersResult(TypedDict):
    """Local user accounts keyed by name."""

    users: dict[UserName, AaaUser]


@register(OS.CISCO_VIPTELA, "show aaa users")
class ShowAaaUsersParser(BaseParser[ShowAaaUsersResult, "ShowAaaUsersResultWithNulls"]):
    """Read each user's groups, authentication type, status and last login."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowAaaUsersResult:
        """Read the NAME / GROUPS / AUTH TYPE / STATUS / LAST LOGIN / EXPIRY table."""
        users = {
            row[0]: AaaUser(
                groups=row[1].split(","),
                auth_type=row[2],
                status=row[3],
                last_login=row[4],
                password_expiry=row[5],
            )
            for header, rows in tables(output)
            if "GROUPS" in header
            for row in rows
            if len(row) == 6
        }
        if not users:
            raise ValueError("No users in the output")
        return ShowAaaUsersResult(users=users)
