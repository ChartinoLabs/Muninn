"""Parse IOS-XE show bfd summary host output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._fields import add, cli_lines, reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bfd_summary_host import (
        ShowBfdSummaryHostResultWithNulls,
    )


Host = Annotated[str, SchemaDoc("Host category for the BFD sessions.")]


class SessionCounts(TypedDict, total=False):
    """Session counts in one host row."""

    session: int
    up: int
    down: int


class ShowBfdSummaryHostResult(TypedDict):
    """BFD sessions by host and the printed total."""

    hosts: dict[Host, SessionCounts]
    total: NotRequired[SessionCounts]


def _counts(columns: list[str], line: str) -> SessionCounts:
    entry: dict = {}
    for key, value in zip(("session", "up", "down"), columns, strict=True):
        if reported(value):
            if not value.isdecimal():
                raise ValueError(f"Invalid session count: {line}")
            entry[key] = int(value)
    return cast(SessionCounts, entry)


def _sparse_row(line: str, starts: list[int]) -> list[str]:
    # Compact output separates fields by one space, including the host name.
    if len(line) <= starts[-1]:
        host, session, up = line.split()
        gaps = re.findall(r"\s+", line)
        if gaps[0] != " ":
            return [host, "", session, up]
        if gaps[1] != " ":
            return [host, session, "", up]
        return [host, session, up, ""]
    return cells(line, starts)


@register(OS.CISCO_IOSXE, "show bfd summary host")
class ShowBfdSummaryHostParser(
    BaseParser[ShowBfdSummaryHostResult, "ShowBfdSummaryHostResultWithNulls"]
):
    """Parse show bfd summary host."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BFD, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBfdSummaryHostResult:
        """Read the reported bfd summary host data."""
        lines = cli_lines(output)
        if not lines or lines[0].split() != ["Host", "Session", "Up", "Down"]:
            raise ValueError(f"Invalid BFD summary header: {lines[:1]}")
        result = ShowBfdSummaryHostResult(hosts={})
        starts = [lines[0].index(key) for key in ("Host", "Session", "Up", "Down")]
        for line in lines[1:]:
            columns = line.split()
            if len(columns) == 3:
                columns = _sparse_row(line, starts)
            if len(columns) != 4:
                raise ValueError(f"Invalid BFD host: {line}")
            entry = _counts(columns[1:], line)
            if columns[0] == "Total":
                if "total" in result:
                    raise ValueError(f"Duplicate total: {line}")
                result["total"] = entry
            else:
                add(result["hosts"], columns[0], entry, line)
        if not result["hosts"]:
            raise ValueError("Missing host rows")
        return result
