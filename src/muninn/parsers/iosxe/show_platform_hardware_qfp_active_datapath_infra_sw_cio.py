"""Parse IOS-XE QFP datapath credit usage and core utilization."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines, is_placeholder
from ._qfp_datapath import cells, column_ids, counters, read_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_datapath_infra_sw_cio import (  # noqa: E501
        ShowQfpDatapathSwCioResultWithNulls,
    )


PortNumber = Annotated[str, SchemaDoc("CIO port ID.")]
Weight = Annotated[str, SchemaDoc("Credit weight for this port.")]
WorkerId = Annotated[str, SchemaDoc("Worker number from the WRKR columns.")]
CoreId = Annotated[str, SchemaDoc("Core ID.")]


class CreditUsage(TypedDict):
    """Available credits for one port and weight."""

    port: str
    global_credits: NotRequired[int]
    workers: dict[WorkerId, int]
    total: NotRequired[int]


class CoreUsage(TypedDict, total=False):
    """Percentage of time spent on each core activity."""

    pp_percent: float
    rx_percent: float
    tm_percent: float
    coff_percent: float
    idle_percent: float


class CoreUtilization(TypedDict):
    """Measurement duration and utilization by core."""

    preceding_seconds: NotRequired[float]
    cores: dict[CoreId, CoreUsage]


class ShowQfpDatapathSwCioResult(TypedDict):
    """Credit usage by port ID and weight, and core utilization."""

    credits_usage: dict[PortNumber, dict[Weight, CreditUsage]]
    core_utilization: NotRequired[CoreUtilization]


def _credits(rows: deque[str]) -> dict[str, dict[str, CreditUsage]]:
    read_row(rows, "Credits Usage:")
    header = read_row(rows, r"ID Port Wght Global ((?:WRKR\d+ )+)Total")
    workers = [name.removeprefix("WRKR") for name in column_ids(header)]
    ends = [m.end() for m in re.finditer(r"Global|WRKR\d+|Total", header[0])]
    credits: dict[str, dict[str, CreditUsage]] = {}
    while rows and not rows[0].lstrip().startswith("Core Utilization"):
        row = read_row(rows, r"(\d+) (\S+) (\d+): (.+)")
        values = counters(row, ["global", *workers, "total"], ends)
        total = values.pop("total", None)
        entry = CreditUsage(
            port=canonical_interface_name(row[2], os=OS.CISCO_IOSXE), workers=values
        )
        if (global_count := values.pop("global", None)) is not None:
            entry["global_credits"] = global_count
        if total is not None:
            entry["total"] = total
        add(credits.setdefault(row[1], {}), row[3], entry, row[0])
    if not credits:
        raise ValueError("Missing credit usage")
    return credits


def _cores(rows: deque[str]) -> CoreUtilization:
    duration = read_row(rows, r"Core Utilization over preceding (.+) seconds")
    read_row(rows, r"-{3,}")
    header = read_row(rows, r"ID: (\d+(?: \d+)*)")
    ids = column_ids(header)
    ends = [m.end() for m in re.finditer(r"\d+", header[0])]
    cores: dict[str, dict[str, float]] = {key: {} for key in ids}
    seen: set[str] = set()
    while rows:
        row = read_row(rows, r"% (PP|RX|TM|COFF|IDLE): (.+)")
        label = row[1]
        if label in seen:
            raise ValueError(f"Duplicate activity: {row[0]}")
        seen.add(label)
        for key, cell in zip(ids, cells(row, ends), strict=True):
            if is_placeholder(cell):
                continue
            if not re.fullmatch(r"\d+(?:\.\d+)?", cell):
                raise ValueError(f"Invalid core percentage: {row[0]}")
            cores[key][f"{label.lower()}_percent"] = float(cell)
    result = CoreUtilization(cores=cast(dict[str, CoreUsage], cores))
    if not is_placeholder(duration[1]):
        if not re.fullmatch(r"\d+(?:\.\d+)?", duration[1]):
            raise ValueError(f"Invalid duration: {duration[0]}")
        result["preceding_seconds"] = float(duration[1])
    return result


@register(OS.CISCO_IOSXE, "show platform hardware qfp active datapath infra sw-cio")
class ShowQfpDatapathSwCioParser(
    BaseParser[ShowQfpDatapathSwCioResult, "ShowQfpDatapathSwCioResultWithNulls"]
):
    """Parse QFP datapath credit usage and core utilization."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpDatapathSwCioResult:
        """Read datapath credit usage and core utilization from the CLI output."""
        rows = deque(cli_lines(output, aligned=True))
        result = ShowQfpDatapathSwCioResult(credits_usage=_credits(rows))
        if rows:
            result["core_utilization"] = _cores(rows)
        return result
