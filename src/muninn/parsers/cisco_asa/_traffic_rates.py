"""Rate windows shared by ASA interface statistics and show traffic."""

import re
from typing import Annotated, TypedDict, cast

from muninn.parsers.cisco_asa._cli import counters
from muninn.parsers.iosxe._columns import NUMBER
from muninn.schema import SchemaDoc


class Rates(TypedDict, total=False):
    """Per-second traffic over one sampling interval."""

    input_packets_per_second: int
    input_bytes_per_second: int
    output_packets_per_second: int
    output_bytes_per_second: int
    drop_packets_per_second: int


RateWindows = dict[Annotated[str, SchemaDoc("Sampling interval in minutes.")], Rates]
_RATE = re.compile(
    rf"(\d+) minute (?:(input|output) rate ({NUMBER}) pkts/sec,\s+"
    rf"({NUMBER}) bytes/sec|drop rate, ({NUMBER}) pkts/sec)"
)


def add_rate(windows: RateWindows, line: str) -> None:
    """Add one input, output, or drop rate to a window."""
    if not (m := _RATE.fullmatch(line)):
        raise ValueError(f"Invalid rate: {line}")
    values = cast(dict, windows.setdefault(m[1], Rates()))
    direction = m[2] or "drop"
    keys = (f"{direction}_packets_per_second", f"{direction}_bytes_per_second")
    if values.keys() & set(keys):
        raise ValueError(f"Repeated rate: {line}")
    values.update(counters(keys, m[3] or m[5], m[4]))
