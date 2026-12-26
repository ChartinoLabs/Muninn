"""Parse IOS-XE show lisp session redundancy output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    cli_lines,
    named_blocks,
)
from muninn.registry import register
from muninn.tags import ParserTag

from ._lisp_statistics import counts

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_session_redundancy import (
        ShowLispSessionRedundancyResultWithNulls,
    )


class Synchronization(TypedDict, total=False):
    """Synchronized and pending session counts."""

    synced: int
    pending_tcp_action: int
    pending_checkpoint: int


class ShowLispSessionRedundancyResult(TypedDict, total=False):
    """LISP session checkpoint state."""

    passive_sessions: Synchronization
    listeners: Synchronization


@register(OS.CISCO_IOSXE, "show lisp session redundancy")
class ShowLispSessionRedundancyParser(
    BaseParser[
        ShowLispSessionRedundancyResult, "ShowLispSessionRedundancyResultWithNulls"
    ]
):
    """Parse show lisp session redundancy output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSessionRedundancyResult:
        """Read each session class and its synchronization counters."""
        lines = cli_lines(output)
        if not lines or lines[0] != "Redundancy for LISP sessions":
            raise ValueError("Missing LISP session redundancy header")
        groups = named_blocks(lines[1:], re.compile("(Passive sessions|Listeners)"))
        result: dict[str, dict[str, int]] = {}
        for name, rows in groups.items():
            if len(rows) != 1:
                raise ValueError(f"Expected one row for {name}: {rows}")
            match = re.fullmatch(
                r"Synced/pending TCP action/pending checkpoint:\s*(.+)", rows[0]
            )
            if not match:
                raise ValueError(f"Invalid session redundancy: {rows[0]}")
            result[name.lower().replace(" ", "_")] = counts(
                rows[0],
                match[1],
                "synced",
                "pending_tcp_action",
                "pending_checkpoint",
            )
        return cast(ShowLispSessionRedundancyResult, result)
