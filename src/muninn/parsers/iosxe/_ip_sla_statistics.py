"""Shared IOS-XE IP SLA operation statistics and multicast tables."""

import re
from typing import Annotated, NotRequired, TypedDict, cast

from muninn.schema import SchemaDoc

from ._fields import counter_value, is_placeholder, named_blocks, read_fields

OperationId = Annotated[str, SchemaDoc("IP SLA operation number.")]
MulticastId = Annotated[str, SchemaDoc("Multicast oper-id.")]


class MulticastStats(TypedDict):
    """Multicast statistics for one oper-id."""

    status: NotRequired[str]
    loss_sd: NotRequired[int]
    delay: NotRequired[str]
    destination: NotRequired[str]


class Statistics(TypedDict):
    """Statistics common to detailed reports and aggregate intervals."""

    type_of_operation: NotRequired[str]
    number_of_successes: NotRequired[int]
    number_of_failures: NotRequired[int]
    multicast_stats: NotRequired[dict[MulticastId, MulticastStats]]


_COMMON = {
    "Type of operation": "type_of_operation",
    "Number of successes": "number_of_successes",
    "Number of failures": "number_of_failures",
}
_TABLE = "oper-id status lossSD delay destination"


def operations(lines: list[str]) -> dict[str, list[str]]:
    """Split a statistics report at each operation ID."""
    return named_blocks(lines, re.compile(r"IPSLA operation id:\s+(\d+)"))


def _multicast(line: str, rows: dict[str, MulticastStats], columns: list[int]) -> None:
    cells = re.split(r"\s{2,}", line)
    if len(cells) != 5:
        cells = [
            line[a:b].strip()
            for a, b in zip(columns, [*columns[1:], len(line)], strict=True)
        ]
    key, status, loss, delay, destination = cells
    if (
        not key.isdecimal()
        or key in rows
        or not any(cells[1:])
        or any(
            len(v.split()) > 1 and not is_placeholder(v) for v in (delay, destination)
        )
    ):
        raise ValueError(f"Invalid or duplicate multicast row: {line}")
    entry = MulticastStats()
    if not is_placeholder(status):
        entry["status"] = status
    if (count := counter_value(loss, line)) is not None:
        entry["loss_sd"] = count
    if not is_placeholder(delay):
        entry["delay"] = delay
    if not is_placeholder(destination):
        entry["destination"] = destination
    rows[key] = entry


def statistics(
    lines: list[str], labels: dict[str, str], integers: set[str]
) -> dict[str, object]:
    """Read counters and any embedded multicast table without losing rows."""
    fields: list[str] = []
    columns: list[int] = []
    multicast: dict[str, MulticastStats] | None = None
    for line in lines:
        if " ".join(line.split()) == _TABLE:
            if multicast is not None:
                raise ValueError(f"Duplicate multicast heading: {line}")
            multicast = {}
            columns = [match.start() for match in re.finditer(r"\S+", line)]
        elif multicast is not None and line[0].isdecimal():
            _multicast(line, multicast, columns)
        else:
            fields.append(line)
    result = cast(
        dict[str, object],
        read_fields(
            fields,
            _COMMON | labels,
            integers | {"number_of_successes", "number_of_failures"},
            strict=True,
        ),
    )
    if multicast is not None:
        if not multicast:
            raise ValueError(f"Missing multicast rows: {lines}")
        result["multicast_stats"] = multicast
    if not result:
        raise ValueError(f"Empty IP SLA statistics: {lines}")
    return result
