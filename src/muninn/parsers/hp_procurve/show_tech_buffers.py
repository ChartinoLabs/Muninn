"""Parse HP ProCurve 'show tech buffers' output."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    Required,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import (
    blocks,
    columns,
    fields,
    insert,
    lines,
    number,
    split_at,
)
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_tech_buffers import (
        ShowTechBuffersResultWithNulls,
    )


SlotNumber = Annotated[str, SchemaDoc("Numeric slot in CRASHData.")]
RecordIndex = Annotated[str, SchemaDoc("Index in the crash log.")]
OwnerId = Annotated[str, SchemaDoc("Owner ID in the allocation table.")]
CounterName = Annotated[str, SchemaDoc("Printed message counter name.")]


class CrashRecord(TypedDict, total=False):
    """Saved crash record and pointer."""

    pointer: str
    address: str
    crash_id: str
    crash_info: str
    event: str
    timestamp: str
    message: str


class CrashLog(TypedDict, total=False):
    """Crash log status, file header, and saved records."""

    status: str
    product: str
    name: str
    date: str
    build: str
    version: str
    directory: str
    cpu: str
    crash_record_index: int
    boot_type: str
    will_boot_type: str
    records: dict[RecordIndex, CrashRecord]


class ManagementModule(TypedDict):
    """Management module role and crash log."""

    role: str
    crash_log: CrashLog


class Allocation(TypedDict):
    """Allocation count and oldest timestamp for one owner."""

    owner_name: NotRequired[str]
    owned: NotRequired[int]
    oldest: NotRequired[str]


class BufferPool(TypedDict, total=False):
    """Message buffer pool statistics and owner allocations."""

    name: Required[str]
    total: int
    free: int
    allocated: int
    min_free: int
    missed: int
    corrupt: int
    structure_check: str
    current_system_time: str
    owners: dict[OwnerId, Allocation]
    note: str


class Slot(TypedDict):
    """Diagnostics for one slot."""

    slot: str
    crash_log: CrashLog
    message_counters: dict[CounterName, int]
    buffer_pool: BufferPool


class ShowTechBuffersResult(TypedDict):
    """Management module crash logs and per-slot buffer diagnostics."""

    management_modules: dict[ModuleNumber, ManagementModule]
    slots: dict[SlotNumber, Slot]


_HEADER = {
    "Product": "product",
    "Name": "name",
    "Date": "date",
    "Build": "build",
    "Version": "version",
    "Directory": "directory",
    "CPU": "cpu",
    "crash rec index": "crash_record_index",
    "boot type": "boot_type",
    "willBootType": "will_boot_type",
}
_RECORD = {
    "crash id": "crash_id",
    "crash info": "crash_info",
    "timestamp": "timestamp",
    "Crash msg": "message",
    "Event": "event",
}
_POINTER = r"CrashRecordPointer\s+\((\w+)\)\s+for Crash Record Index (\d+)"
_MODULE = r"(.+ Management Module \d+) Crash Log"
_SLOT = r"Slot (\d+)"
_POOL = ("total", "free", "allocated", "min_free", "missed", "corrupt")


def _expect(rows: list[str], pattern: str) -> re.Match[str]:
    match = re.fullmatch(pattern, rows[0].strip()) if rows else None
    if not match:
        raise ValueError(f"Unexpected buffer diagnostics: {rows[:1]}")
    rows.pop(0)
    return match


def _log_field(row: str) -> str:
    # Some labels use "=". Leave punctuation in the field value untouched.
    if row.startswith("Mgmt Module "):
        return f"Event: {row}"
    return re.sub(r"^([^:=]+)=", r"\1:", row)


def _records(rows: list[str]) -> dict[str, CrashRecord]:
    records: dict[str, CrashRecord] = {}
    while rows:
        pointer, index = _expect(rows, _POINTER).groups()
        address = _expect(rows, rf"-+ Crash Record:\s+{index} at (\S+) -+")[1]
        details, rows = split_at(rows, "-+")
        _expect(rows, "-+")
        labels = [_log_field(row) for row in details]
        record = cast(CrashRecord, fields(labels, _RECORD))
        record["address"] = address
        record["pointer"] = pointer
        insert(records, index, record, f"Crash Record: {index}")
    return records


def _log(rows: list[str]) -> CrashLog:
    rows = [row.strip() for row in rows]
    if rows and rows[0].startswith("Crash Log "):
        if len(rows) > 1:
            raise ValueError(f"Unexpected row after crash status: {rows[1]}")
        return CrashLog(status=rows[0])
    _expect(rows, r"\.+Crash Log File Header\.+")
    header, tail = split_at(rows, r"\.+")
    _expect(tail, r"\.+")
    log = cast(
        CrashLog,
        fields(
            [_log_field(row) for row in header],
            _HEADER,
            numbers=("crash_record_index",),
        ),
    )
    if tail and tail[0] == "No Saved Crash Information":
        if len(tail) > 1:
            raise ValueError(f"Unexpected row after crash status: {tail[1]}")
        log["status"] = tail[0]
    elif tail:
        log["records"] = _records(tail)
    if not log:
        raise ValueError(f"Missing crash log data: {rows}")
    return log


def _modules(rows: list[str]) -> dict[str, ManagementModule]:
    modules: dict[str, ManagementModule] = {}
    for label, body in blocks(rows, _MODULE):
        role, key = label.split(" Management Module ")
        module = ManagementModule(role=role, crash_log=_log(body))
        insert(modules, key, module, label)
    return modules


def _counters(rows: list[str]) -> dict[str, int]:
    counters: dict[str, int] = {}
    seen: set[str] = set()
    for row in rows:
        row = row.strip()
        match = re.fullmatch(r"([\w ]+?)\s*=\s*(\S+)\s+([\w ]+?)\s*=\s*(\S+)", row)
        if not match:
            raise ValueError(f"Invalid message counters: {row}")
        for key, value in ((match[1], match[2]), (match[3], match[4])):
            if not populated(key) or key in seen:
                raise ValueError(f"Missing or duplicate message counter: {row}")
            seen.add(key)
            if populated(value):
                counters[key] = number(value, row)
    if not counters:
        raise ValueError("Missing message counters")
    return counters


def _allocations(rows: list[str]) -> dict[str, Allocation]:
    _expect(rows, r"OwnerName\s+OwnerID\s+#Owned\s+Oldest")
    ruler = rows[0] if rows else ""
    _expect(rows, r"-+\s+-+\s+-+\s+-+")
    end = ruler.index(" ", ruler.index("-"))
    owners: dict[str, Allocation] = {}
    for row in rows:
        # A long owner such as tagentConsole pushes all later columns right.
        overflow = len(row[end:].split(" ", 1)[0])
        name, key, count, oldest = columns(
            row, ruler[:end] + "-" * overflow + ruler[end:]
        )
        if not re.fullmatch(r"[a-fA-F0-9]+", key):
            raise ValueError(f"Invalid owner allocation: {row}")
        entry = Allocation()
        if populated(count):
            entry["owned"] = number(count, row)
        if populated(oldest):
            if not re.fullmatch(r"\S+\s+\S+", oldest):
                raise ValueError(f"Invalid oldest allocation: {row}")
            entry["oldest"] = oldest
        if populated(name):
            entry["owner_name"] = name
        insert(owners, key, entry, row)
    if not owners:
        raise ValueError("Missing allocation statistics")
    return owners


def _pool(rows: list[str]) -> BufferPool:
    _expect(rows, r"total\s+free\s+allocated\s+min-free\s+missed\s+corrupt")
    ruler = rows[0] if rows else ""
    _expect(rows, r"(?:-+\s+){5}-+")
    start = ruler.index("-")
    stats = rows.pop(0) if rows else ""
    name = stats[:start].strip()
    if not populated(name) or len(name.split()) != 1:
        raise ValueError(f"Invalid buffer pool: {stats}")
    counts = stats[start:].split()
    if len(counts) != len(_POOL):
        counts = columns(stats[start:], ruler[start:])
    if not any(counts):
        raise ValueError(f"Missing buffer pool statistics: {stats}")
    pool = cast(
        BufferPool,
        {
            key: number(value, stats)
            for key, value in zip(_POOL, counts, strict=True)
            if populated(value)
        },
    )
    pool["name"] = name
    pool["structure_check"] = _expect(rows, r"Checking buffer pool structures\.+ (.+)")[
        1
    ]
    if not rows:
        return pool
    _expect(rows, "Allocation statistics for MSG buffer pool:")
    pool["current_system_time"] = _expect(rows, r"Current system time: (.+)")[1]
    rows, footer = split_at(rows, r"Note: .+")
    if footer:
        pool["note"] = footer[0].strip().removeprefix("Note: ")
        if len(footer) > 1:
            raise ValueError(f"Unexpected row after allocation note: {footer[1]}")
    pool["owners"] = _allocations(rows)
    return pool


def _slot(rows: list[str]) -> Slot:
    _expect(rows, "CRASHLogfileshow")
    label = _expect(rows, r"slot (\w+):")[1]
    _expect(rows, "-+")
    log, rows = split_at(rows, "CRASHData")
    for heading in ("CRASHData", "MSGCOUNTERSshow"):
        _expect(rows, heading)
        _expect(rows, f"slot {label}:")
        _expect(rows, "-+")
    counters, rows = split_at(rows, "MSGpoolStatsShow")
    _expect(rows, "MSGpoolStatsShow")
    _expect(rows, f"slot {label}:")
    _expect(rows, "-+")
    return Slot(
        slot=label,
        crash_log=_log(log),
        message_counters=_counters(counters),
        buffer_pool=_pool(rows),
    )


@register(OS.HP_PROCURVE, "show tech buffers")
class ShowTechBuffersParser(
    BaseParser[ShowTechBuffersResult, "ShowTechBuffersResultWithNulls"]
):
    """Parse 'show tech buffers'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTechBuffersResult:
        """Read the output of 'show tech buffers'."""
        rows = lines(output, cls.command, "CRASHLogfileshow")
        logs, rows = split_at(rows, "CRASHData")
        _expect(rows, "CRASHData")
        result = ShowTechBuffersResult(management_modules=_modules(logs), slots={})
        for key, body in blocks(rows, _SLOT):
            insert(result["slots"], key, _slot(body), f"Slot {key}")
        if not result["management_modules"] or not result["slots"]:
            raise ValueError("Incomplete buffer diagnostics")
        return result
