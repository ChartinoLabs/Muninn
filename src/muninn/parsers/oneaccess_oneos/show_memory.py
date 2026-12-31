"""Parse OneAccess OneOS 'show memory' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import insert, lines, present, require
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_memory import ShowMemoryResultWithNulls

Area = Annotated[str, SchemaDoc("Memory area, partition, pool, or file system name.")]


class Usage(TypedDict):
    """Reported sizes in their original units."""

    total_kbytes: NotRequired[int]
    used_kbytes: NotRequired[int]
    free_kbytes: NotRequired[int]
    used_percent: NotRequired[float]
    free_percent: NotRequired[float]
    total_mib: NotRequired[float]
    total_gib: NotRequired[float]
    free_mib: NotRequired[float]
    used_mib: NotRequired[float]


class Partition(TypedDict):
    """Memory partition and its pools."""

    usage: NotRequired[Usage]
    areas: NotRequired[dict[Area, Usage]]
    file_systems: NotRequired[dict[Area, Usage]]


class ShowMemoryResult(TypedDict):
    """Memory totals, allocations, and utilization by area."""

    areas: NotRequired[dict[Area, Usage]]
    partitions: NotRequired[dict[Area, Partition]]
    removable_disks: NotRequired[list[str]]


def _legacy(rows: list[str]) -> dict[str, Usage]:
    result: dict[str, Usage] = {}
    current: dict = {}
    for row in rows:
        if re.fullmatch(r"[| ]+", row):
            continue
        m = require(
            r"\|[ :.]*([A-Za-z][^|]*?)\s*\|\s*([\d ]+|-+|N/A)\s*\|"
            r"\s*(?:([\d.]+)%|-+%?|N/A)?\s*\|",
            row,
        )
        name = m[1]
        size = m[2].replace(" ", "")
        if name in ("used", "free"):
            if not result:
                raise ValueError(f"Orphan memory usage: {row}")
            if present(size):
                insert(current, name + "_kbytes", int(size), row)
            if m[3]:
                insert(current, name + "_percent", float(m[3]), row)
        else:
            current = {"total_kbytes": int(size)} if present(size) else {}
            insert(result, name, cast(Usage, current), row)
    return result


def _usage(row: str, m: re.Match[str]) -> Usage:
    result: dict = {}
    for key, value in (("total", m[3]), ("free", m[4])):
        if not present(value) or value.lower() == "na":
            continue
        size = re.fullmatch(r"(used:)?(\d+(?:\.\d+)?)([MG]iB)", value)
        if not size:
            raise ValueError(f"Invalid memory size: {row}")
        name = "used" if size[1] else key
        field = f"{name}_{size[3].lower()}"
        if field not in Usage.__annotations__:
            raise ValueError(f"Unexpected memory unit: {row}")
        insert(result, field, float(size[2]), row)
    if m[5]:
        result["used_percent"] = float(m[5])
    return cast(Usage, result)


def _partitions(rows: list[str]) -> ShowMemoryResult:
    result = ShowMemoryResult(partitions={})
    current: Partition | None = None
    for row in rows:
        if re.fullmatch(r"[| ]+", row):
            continue
        m = require(
            r"\|\s*(- )?([^|]+?)\s*\|\s*([^ |]*)\s*\|"
            r"\s*([^ |]*)\s*\|\s*(?:([\d.]+)%|-+%?|N/A)?\s*\|",
            row,
        )
        name = m[2]
        usage = _usage(row, m)
        if name == "Removable disks" and not usage:
            insert(cast(dict, result), "removable_disks", [], row)
        elif not m[1]:
            current = Partition()
            insert(result["partitions"], name, current, row)
            if usage:
                current["usage"] = usage
        elif current is None:
            raise ValueError(f"Missing partition: {row}")
        elif name == "Linux File Systems":
            insert(cast(dict, current), "file_systems", {}, row)
        else:
            areas = (
                current["file_systems"]
                if "file_systems" in current
                else current.setdefault("areas", {})
            )
            insert(areas, name, usage, row)
    return result


@register(OS.ONEACCESS_ONEOS, "show memory")
class ShowMemoryParser(BaseParser[ShowMemoryResult, "ShowMemoryResultWithNulls"]):
    """Parse 'show memory'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowMemoryResult:
        """Read memory totals, allocations, and utilization by area."""
        rows = [
            row
            for row in lines(output, cls.command)
            if not re.fullmatch(r"[=|-]+", row)
        ]
        if len(rows) < 2:
            raise ValueError(f"Missing memory data: {rows}")
        header = " ".join(rows.pop(0).split())
        if header == "| Memory status report | Kbytes | |":
            return {"areas": _legacy(rows)}
        if header != "| Memory status report | Total | Free | Use % |":
            raise ValueError(f"Unknown memory table: {header}")
        return _partitions(rows)
