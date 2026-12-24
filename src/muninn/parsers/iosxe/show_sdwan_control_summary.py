"""Parser for 'show sdwan control summary' on IOS-XE."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._sdwan import read_number, read_row, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_control_summary import (
        ShowSdwanControlSummaryResultWithNulls,
    )

SummaryId = Annotated[str, SchemaDoc("Control instance number.")]


class ControlCounts(TypedDict):
    """Controller counts for one summary."""

    vbond_counts: int
    vmanage_counts: int
    vsmart_counts: int
    valid_controller_counts: NotRequired[int]


class ShowSdwanControlSummaryResult(TypedDict):
    """Control summaries keyed by instance."""

    control_summary: dict[SummaryId, ControlCounts]


_TABLE_HEADING = (
    "VALID",
    "VBOND VMANAGE VSMART CONTROLLER",
    "INSTANCE COUNTS COUNTS COUNTS COUNTS",
)
_TABLE_ROW = r"(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+|-)"


def _read_record(rows: deque[str]) -> tuple[str, ControlCounts]:
    """Read a heading followed by one line per count."""
    instance = read_row(rows, r"control summary\s+(\d+)")[1]
    return instance, ControlCounts(
        vbond_counts=read_number(rows, "vbond_counts"),
        vmanage_counts=read_number(rows, "vmanage_counts"),
        vsmart_counts=read_number(rows, "vsmart_counts"),
    )


def _read_table_row(rows: deque[str]) -> tuple[str, ControlCounts]:
    instance, vbond, vmanage, vsmart, valid = read_row(rows, _TABLE_ROW).groups()
    counts = ControlCounts(
        vbond_counts=int(vbond), vmanage_counts=int(vmanage), vsmart_counts=int(vsmart)
    )
    if valid != "-":
        counts["valid_controller_counts"] = int(valid)
    return instance, counts


@register(OS.CISCO_IOSXE, "show sdwan control summary")
class ShowSdwanControlSummaryParser(
    BaseParser[ShowSdwanControlSummaryResult, "ShowSdwanControlSummaryResultWithNulls"]
):
    """Read controller counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanControlSummaryResult:
        """Parse control summary records."""
        rows = read_rows(output)
        if rows and re.fullmatch(r"\S+#\s+show sdwan control summary", rows[0]):
            rows.popleft()
        read = _read_record
        if tuple(" ".join(row.split()) for row in rows)[:3] == _TABLE_HEADING:
            for _ in _TABLE_HEADING:
                rows.popleft()
            read_row(rows, "-+")
            read = _read_table_row
        summaries: dict[str, ControlCounts] = {}
        while rows:
            instance, counts = read(rows)
            if instance in summaries:
                msg = f"Duplicate control summary: {instance}"
                raise ValueError(msg)
            summaries[instance] = counts
        if not summaries:
            raise ValueError("No control summaries found")
        return ShowSdwanControlSummaryResult(control_summary=summaries)
