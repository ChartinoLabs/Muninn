"""Read aligned counters in IOS-XE module GE and HQF statistics."""

import re
from collections.abc import Iterator

from muninn.parsers.iosxe._evpn import table_rows
from muninn.parsers.iosxe._fields import CELL
from muninn.parsers.iosxe._ospf import table_values


def counter_rows(
    lines: list[str], starts: list[int]
) -> Iterator[tuple[str, str, list[str]]]:
    """Keep blank counters in place, including after a wrapped label."""
    for line in table_rows(iter(lines), starts[0]):
        if "\n" in line:
            name, tail = line.split("\n")
            if len(name) < starts[0] - 1 or "  " in name.strip():
                raise ValueError(f"Invalid wrapped statistic: {line}")
            values = table_values(tail, 0, starts)
        else:
            # A label can fill the space up to the first counter.
            gap = re.search(r"\s{2,}", line)
            end = starts[0]
            if gap and (
                gap.start() < end
                or len(re.findall(CELL, line[gap.end() :])) == len(starts)
            ):
                end = gap.start()
            name = line[:end].strip()
            values = table_values(line, end, starts)
        if not name or not any(values):
            raise ValueError(f"Invalid statistic: {line}")
        yield line, name, values
