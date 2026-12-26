"""Parse IOS-XE QFP datapath utilization by subdevice."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._qfp_datapath import counters, read_row
from .show_platform_hardware_qfp_active_datapath_utilization_summary import (
    CppId,
    Interval,
    IntervalEntry,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_datapath_utilization import (  # noqa: E501
        ShowQfpDatapathUtilizationResultWithNulls,
    )


SubdeviceId = Annotated[str, SchemaDoc("CPP subdevice number.")]


class Utilization(IntervalEntry):
    """Interval totals and loads with the breakdown by traffic priority."""

    input_priority_pps: NotRequired[int]
    input_priority_bps: NotRequired[int]
    input_non_priority_pps: NotRequired[int]
    input_non_priority_bps: NotRequired[int]
    output_priority_pps: NotRequired[int]
    output_priority_bps: NotRequired[int]
    output_non_priority_pps: NotRequired[int]
    output_non_priority_bps: NotRequired[int]


class Subdevice(TypedDict):
    """Measurements over the printed intervals."""

    intervals: dict[Interval, Utilization]


class Cpp(TypedDict):
    """Subdevices of one Cisco Packet Processor."""

    subdevices: dict[SubdeviceId, Subdevice]


class ShowQfpDatapathUtilizationResult(TypedDict):
    """Datapath utilization by processor, subdevice, and interval."""

    cpps: dict[CppId, Cpp]


_LOADS = {
    "Processing: Load": "processing_load_pct",
    "Crypto: Load": "crypto_load_pct",
    "RX: Load": "rx_load_pct",
    "TX: Load": "tx_load_pct",
    "Idle": "idle_pct",
}


def _rates(
    rows: deque[str], values: dict[str, dict[str, int]], ends: list[int], direction: str
) -> None:
    for label, suffix in (
        ("Priority", "_priority"),
        ("Non-Priority", "_non_priority"),
        ("Total", ""),
    ):
        prefix = f"{direction}: " if label == "Priority" else ""
        if not prefix and (not rows or not rows[0].lstrip().startswith(label)):
            continue
        for unit in ("pps", "bps"):
            if unit == "bps" and (not rows or not rows[0].lstrip().startswith("(bps)")):
                continue
            title = f"{prefix}{label} " if unit == "pps" else ""
            row = read_row(rows, rf"{title}\({unit}\) (.+)")
            field = f"{direction.lower()}{suffix}_{unit}"
            for key, value in counters(row, list(values), ends).items():
                values[key][field] = value


def _metrics(
    rows: deque[str], keys: list[str], ends: list[int]
) -> dict[str, Utilization]:
    values: dict[str, dict[str, int]] = {key: {} for key in keys}
    for direction in ("Input", "Output"):
        _rates(rows, values, ends, direction)
    loads = _LOADS.copy()
    banner = False
    while rows and not rows[0].lstrip().startswith("CPP "):
        if not banner and rows[0].strip() == "Crypto/IO":
            banner = True
            rows.popleft()
            continue
        row = read_row(rows, r"(.+?) \(pct\) (.+)")
        label = " ".join(row[1].split())
        if label not in loads:
            raise ValueError(f"Unexpected utilization row: {row[0]}")
        field = loads.pop(label)
        for key, value in counters(row, keys, ends).items():
            values[key][field] = value
    return cast(dict[str, Utilization], values)


@register(OS.CISCO_IOSXE, "show platform hardware qfp active datapath utilization")
class ShowQfpDatapathUtilizationParser(
    BaseParser[
        ShowQfpDatapathUtilizationResult, "ShowQfpDatapathUtilizationResultWithNulls"
    ]
):
    """Parse QFP datapath utilization by subdevice."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpDatapathUtilizationResult:
        """Read datapath utilization by subdevice from the CLI output."""
        rows = deque(cli_lines(output, aligned=True))
        cpps: dict[str, Cpp] = {}
        while rows:
            header = read_row(rows, r"CPP (\d+): Subdev (\d+)((?: \d+ (?:secs|min))+)")
            keys = [
                f"{number}_{unit}"
                for number, unit in re.findall(r"(\d+)\s+(\w+)", header[3])
            ]
            if len(set(keys)) != len(keys):
                raise ValueError(f"Duplicate interval: {header[0]}")
            cpp = cpps.setdefault(header[1], Cpp(subdevices={}))
            ends = [m.end() for m in re.finditer(r"secs|min", header[0])]
            data = Subdevice(intervals=_metrics(rows, keys, ends))
            add(cpp["subdevices"], header[2], data, header[0])
        if not cpps:
            raise ValueError("Missing CPP utilization")
        return {"cpps": cpps}
