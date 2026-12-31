"""Parse Check Point Gaia 'show users' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import (
    aligned_rows,
    columns,
    insert,
    lines,
    number,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_users import ShowUsersResultWithNulls


UserName = Annotated[str, SchemaDoc("Gaia user name.")]


class User(TypedDict, total=False):
    """Account identifiers, paths, real name, and privileges."""

    uid: int
    gid: int
    home_dir: str
    shell: str
    real_name: str
    privileges: str


class ShowUsersResult(TypedDict):
    """Account details by user name."""

    users: dict[UserName, User]


_LABELS = ("User", "Uid", "Gid", "Home Dir.", "Shell", "Real Name", "Privileges")
_ROW = re.compile(
    r"(?P<user>\S+)\s+(?P<uid>\S+)\s+(?P<gid>\S+)\s+"
    r"(?P<home_dir>\S+)\s+(?P<shell>\S+)"
    r"(?:\s+(?P<real_name>.+?)(?:\s{2,}(?P<privileges>.+))?)?"
)


def _user(row: str, header: str) -> dict[str, str]:
    cells = columns(row, header, _LABELS)
    aligned = all(not populated(v) or len(v.split()) == 1 for v in cells[:5])
    if aligned and any(cells[1:]):
        # When the real name overflows, the padding before privileges moves.
        if cells[-2] and ("  " in cells[-2] or "  " in cells[-1]):
            tail = row[header.strip().index("Real Name") :]
            cells[-2:] = re.split(r"\s{2,}", tail.strip(), maxsplit=1)
        return dict(zip(_ROW.groupindex, cells, strict=True))
    # Paths that overflow their columns can also shift the remaining fields.
    match = _ROW.fullmatch(row)
    if not match:
        raise ValueError(f"Invalid user: {row}")
    return match.groupdict("")


@register(OS.CHECKPOINT_GAIA, "show users")
class ShowUsersParser(BaseParser[ShowUsersResult, "ShowUsersResultWithNulls"]):
    """Parse 'show users'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA, ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowUsersResult:
        """Parse the output of 'show users'."""
        rows = lines(output, cls.command)
        users: dict[str, User] = {}
        for row, header in aligned_rows(rows, _LABELS):
            fields = _user(row, header)
            name = fields.pop("user")
            entry: dict[str, int | str] = {}
            for key, value in fields.items():
                if populated(value):
                    entry[key] = number(value, row) if key in {"uid", "gid"} else value
            insert(users, name, cast(User, entry), row)
        return {"users": users}
