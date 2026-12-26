"""Parse 'show nxsecure policy status' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.parsers.nxos._fields import table_lines
from muninn.parsers.nxos._multicast import aligned
from muninn.parsers.nxos._routing import row_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nxsecure_policy_status import (
        ShowNxsecurePolicyStatusResultWithNulls,
    )


PolicyId = Annotated[str, SchemaDoc("NX-Secure policy ID.")]


class Policy(TypedDict, total=False):
    """Policy package, modes, and hit count."""

    name: str
    package: str
    original: str
    override: str
    current: str
    hits: int


class ShowNxsecurePolicyStatusResult(TypedDict):
    """Policy status by policy ID."""

    policies: dict[PolicyId, Policy]


_ROW = re.compile(
    r"(\S+)\s+(?P<name>\S+)\s+(?P<package>\S+)\s+(?P<original>\S+)\s+"
    r"(?P<override>(?i:not set)|\S+)\s+(?P<current>\S+)\s+(?P<hits>\S+)"
)


@register(OS.CISCO_NXOS, "show nxsecure policy status")
class ShowNxsecurePolicyStatusParser(
    BaseParser[
        ShowNxsecurePolicyStatusResult, "ShowNxsecurePolicyStatusResultWithNulls"
    ]
):
    """Parse 'show nxsecure policy status' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowNxsecurePolicyStatusResult:
        """Parse 'show nxsecure policy status' output."""
        rows = list(
            table_lines(
                output,
                "show nxsecure policy status",
                identifier=r"\S+[ \t]+\S+(?:[ \t]+\S+)?",
            )
        )
        if (
            not rows
            or " ".join(rows[0].split())
            != "Id Name Package Original Override Current Hits"
        ):
            raise ValueError(f"Expected policy columns: {rows[:1]}")
        starts = tuple(m.start() for m in re.finditer(r"\S+", rows[0]))
        policies: dict[str, Policy] = {}
        for row in rows[1:]:
            # A full-width name or package can touch the following field.
            for end in starts[2:4]:
                if len(row.split()) < len(starts) and re.match(
                    r"\S\S", row[end - 1 : end + 1]
                ):
                    row = row[:end] + " " + row[end:]
                    break
            cells = (
                aligned(row, starts, r"(?i:not set)|\S+")
                if len(row.split()) >= 5
                else row
            )
            if not (match := _ROW.fullmatch(cells)) or placeholder(match[1]):
                raise ValueError(f"Invalid policy: {row}")
            insert(policies, match[1], cast(Policy, row_fields(match, hits=int)), row)
        if not policies:
            raise ValueError("Missing NX-Secure policies")
        return {"policies": policies}
