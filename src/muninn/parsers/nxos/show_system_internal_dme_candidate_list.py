"""Parse NX-OS candidate database lock."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert
from muninn.parsers.nxos._fields import table_lines
from muninn.parsers.nxos._multicast import aligned
from muninn.parsers.nxos._routing import row_fields
from muninn.parsers.nxos._tables import NUMBER
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_internal_dme_candidate_list import (
        ShowSystemInternalDmeCandidateListResultWithNulls,
    )


DatabaseName = Annotated[str, SchemaDoc("Candidate database name.")]


class Candidate(TypedDict, total=False):
    """Database ID, lock owner, and flag."""

    db_id: int
    pid_holding_lock: int
    db_flag: str


class ShowSystemInternalDmeCandidateListResult(TypedDict):
    """Candidate databases by name."""

    candidates: dict[DatabaseName, Candidate]


_ROW = re.compile(
    rf"(\S+)\s+(?P<db_id>{NUMBER})\s+(?P<pid_holding_lock>{NUMBER})\s+(?P<db_flag>\S+)"
)


@register(OS.CISCO_NXOS, "show system internal dme candidate-list")
class ShowSystemInternalDmeCandidateListParser(
    BaseParser[
        ShowSystemInternalDmeCandidateListResult,
        "ShowSystemInternalDmeCandidateListResultWithNulls",
    ]
):
    """Parse candidate database lock."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemInternalDmeCandidateListResult:
        """Parse the CLI output."""
        rows = table_lines(
            output,
            "show system internal dme candidate-list",
            identifier=r"\w[\w.-]{29,}",
        )
        header = next(rows, "")
        if (
            " ".join(header.split())
            != "Candidate DB Name DB ID PID Holding Lock DB Flag"
        ):
            raise ValueError(f"Invalid candidate heading: {header}")
        candidates: dict[str, Candidate] = {}
        starts = (
            0,
            header.index("DB ID"),
            header.index("PID"),
            header.index("DB Flag"),
        )
        for row in rows:
            if not (m := _ROW.fullmatch(aligned(row, starts))):
                raise ValueError(f"Invalid candidate: {row}")
            entry = cast(Candidate, row_fields(m, db_id=int, pid_holding_lock=int))
            insert(candidates, m[1], entry, row)
        if not candidates:
            raise ValueError("No candidate databases")
        return {"candidates": candidates}
