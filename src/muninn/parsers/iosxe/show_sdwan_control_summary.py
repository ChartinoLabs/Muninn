"""Parser for 'show sdwan control summary' on IOS-XE."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._sdwan import read_number, read_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_control_summary import (
        ShowSdwanControlSummaryResultWithNulls,
    )

SummaryId = Annotated[str, SchemaDoc("Identifier printed after control summary.")]


class ControlCounts(TypedDict):
    """Controller counts for one summary."""

    vbond_counts: int
    vmanage_counts: int
    vsmart_counts: int


class ShowSdwanControlSummaryResult(TypedDict):
    """Control summaries keyed by the printed identifier."""

    control_summary: dict[SummaryId, ControlCounts]


@register(OS.CISCO_IOSXE, "show sdwan control summary")
class ShowSdwanControlSummaryParser(
    BaseParser[ShowSdwanControlSummaryResult, "ShowSdwanControlSummaryResultWithNulls"]
):
    """Read controller counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanControlSummaryResult:
        """Parse control summary records."""
        rows = deque(line.strip() for line in output.splitlines() if line.strip())
        if rows and re.fullmatch(r"\S+#\s+show sdwan control summary", rows[0]):
            rows.popleft()
        summaries: dict[str, ControlCounts] = {}
        while rows:
            header = read_row(rows, r"control summary\s+(\d+)")
            if header[1] in summaries:
                msg = f"Duplicate control summary: {header[0]}"
                raise ValueError(msg)
            summaries[header[1]] = ControlCounts(
                vbond_counts=read_number(rows, "vbond_counts"),
                vmanage_counts=read_number(rows, "vmanage_counts"),
                vsmart_counts=read_number(rows, "vsmart_counts"),
            )
        if not summaries:
            raise ValueError("No control summaries found")
        return ShowSdwanControlSummaryResult(control_summary=summaries)
