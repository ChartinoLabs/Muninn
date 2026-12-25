"""Parse show sdwan app-fwd dpi summary on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._sdwan_tables import cells, missing, number, table

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_app_fwd_dpi_summary import (
        ShowSdwanAppFwdDpiSummaryResultWithNulls,
    )


MonitorName = Annotated[str, SchemaDoc("Flow monitor name.")]


class Monitor(TypedDict):
    """Flow cache and timeout counters."""

    cache_size: NotRequired[int]
    current_entries: NotRequired[int]
    high_watermark: NotRequired[int]
    flows_added: NotRequired[int]
    flows_aged: NotRequired[int]
    active_flows_timed_out: NotRequired[int]
    inactive_flows_timed_out: NotRequired[int]


class ShowSdwanAppFwdDpiSummaryResult(TypedDict):
    """Flow counters by monitor name."""

    monitors: dict[MonitorName, Monitor]


@register(OS.CISCO_IOSXE, "show sdwan app-fwd dpi summary")
class ShowSdwanAppFwdDpiSummaryParser(
    BaseParser[
        ShowSdwanAppFwdDpiSummaryResult, "ShowSdwanAppFwdDpiSummaryResultWithNulls"
    ]
):
    """Parse show sdwan app-fwd dpi summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppFwdDpiSummaryResult:
        """Read the CLI records and reject unexpected rows."""
        header, rows = table(output, "NAME SIZE ENTRIES WATERMARK ADDED AGED OUT OUT")
        result = ShowSdwanAppFwdDpiSummaryResult(monitors={})
        while rows:
            line = rows.popleft()
            name, *values = cells(line, header)
            if not name or not any(values):
                raise ValueError(f"Missing monitor data: {line}")
            entry = {
                key: number(value, line)
                for key, value in zip(Monitor.__annotations__, values, strict=True)
                if not missing(value)
            }
            add(result["monitors"], name, cast(Monitor, entry), line)
        return result
