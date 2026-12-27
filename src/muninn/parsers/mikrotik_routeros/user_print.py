"""Parse 'user print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import named_rows
from ._print_table import table_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.user_print import UserPrintResultWithNulls


UserName = Annotated[str, SchemaDoc("RouterOS user name.")]


class User(TypedDict):
    """Account group, address restriction, and last login."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    group: str
    address: NotRequired[str]
    last_logged_in: NotRequired[str]


class UserPrintResult(TypedDict):
    """User accounts by name."""

    users: dict[UserName, User]


@register(OS.MIKROTIK_ROUTEROS, "user print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "user print")
class UserPrintParser(BaseParser[UserPrintResult, "UserPrintResultWithNulls"]):
    """Read RouterOS user accounts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA, ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> UserPrintResult:
        """Parse 'user print' output."""
        rows = table_rows(output, "# NAME GROUP ADDRESS LAST-LOGGED-IN")
        return {"users": named_rows(rows, User)}
