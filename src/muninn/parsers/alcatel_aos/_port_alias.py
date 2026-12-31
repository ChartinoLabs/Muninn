"""Read the chassis port table shared by 'show interfaces alias' and 'port'."""

import re
from typing import TypedDict, cast

from muninn.parsers.alcatel_aos._aos_fields import PORT, cells, columns, port, reported

HEADING = "Chas/ Slot/ Admin Link WTR WTS Alias Port Status Status (sec) (msec)"


class PortAlias(TypedDict, total=False):
    """Port status, timers, and quoted alias."""

    admin_status: str
    link_status: str
    wtr_seconds: int
    wts_milliseconds: int
    alias: str


def alias_rows(rows: list[str]) -> list[str]:
    """Join a wrapped quoted alias without consuming the next port."""
    joined: list[str] = []
    for row in rows:
        if (
            joined
            and '"' in joined[-1]
            and not joined[-1].partition('"')[2].endswith('"')
        ):
            if re.match(rf"\s*\*?\s*{PORT}\s", row):
                raise ValueError(f"Unterminated alias: {joined[-1]}")
            joined[-1] += row.lstrip()
        else:
            joined.append(row)
    return joined


def alias_values(row: str, cuts: list[int]) -> list[str]:
    """Read the optional quoted alias separately from the status columns."""
    prefix, quote, alias = row.partition('"')
    # The recovery layout allows a space after the port and WTR markers.
    prefix = re.sub(r"([*#])(\s+)", r"\2\1", prefix)
    if quote:
        if not alias.endswith('"'):
            raise ValueError(f"Invalid port alias: {row}")
        alias = alias[:-1]
    elif len(prefix.split()) > len(cuts):
        prefix, value = prefix.rsplit(maxsplit=1)
        if reported(value):
            raise ValueError(f"Invalid port alias: {row}")
    return [*columns(prefix, cuts[:-1]), alias]


def alias_row(row: str, cuts: list[int]) -> tuple[str, PortAlias]:
    """Read a chassis/slot/port row, preserving spaces in the alias."""
    name, *values = alias_values(row, cuts)
    fields = cells(
        row,
        ("admin_status", "link_status", "wtr_seconds", "wts_milliseconds", "alias"),
        values,
        numbers=("wtr_seconds", "wts_milliseconds"),
    )
    return port(name, row), cast(PortAlias, fields)
