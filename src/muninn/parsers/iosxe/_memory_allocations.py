"""Allocator summaries shared by IOS-XE memory reports."""

import re
from typing import Annotated, TypedDict

from muninn.schema import SchemaDoc

from ._fields import add, blocks
from ._security import NUMBER
from .show_memory import PoolName

ProgramCounter = Annotated[str, SchemaDoc("Allocator program counter and offset.")]
AllocationName = Annotated[str, SchemaDoc("Allocation name.")]


class Allocation(TypedDict, total=False):
    """Reported total and count for a name and program counter."""

    total: int
    count: int


Allocations = dict[PoolName, dict[AllocationName, dict[ProgramCounter, Allocation]]]


def allocations(lines: list[str], heading: str) -> Allocations:
    """Retain empty pool sections and distinguish repeated names by PC."""
    result: Allocations = {}
    for header, body in blocks(lines, heading + r"\s+(.+)"):
        if not body or body[0].split() != ["Total", "Count", "Name", "PC"]:
            raise ValueError(f"Missing allocator headings: {body[:1]}")
        add(result, header[1], {}, header[0])
        pool = result[header[1]]
        for line in body[1:]:
            row = re.fullmatch(
                rf"{NUMBER}\s+{NUMBER}\s+(.+?)\s*:([\da-fA-F]+\+[\da-fA-F]+)", line
            )
            if not row:
                raise ValueError(f"Invalid allocation: {line}")
            entry = Allocation()
            if row[1]:
                entry["total"] = int(row[1])
            if row[2]:
                entry["count"] = int(row[2])
            add(pool.setdefault(row[3], {}), row[4], entry, line)
    if not result:
        raise ValueError("Missing allocator summary")
    return result
