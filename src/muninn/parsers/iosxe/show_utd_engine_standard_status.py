"""Parse IOS-XE 'show utd engine standard status' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, is_placeholder, read_fields
from ._security import PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_utd_engine_standard_status import (
        ShowUtdEngineStandardStatusResultWithNulls,
    )


EngineNumber = Annotated[str, SchemaDoc("UTD engine number.")]


class Memory(TypedDict, total=False):
    """System memory usage and health."""

    usage_percent: float
    status: str


class Engine(TypedDict, total=False):
    """Running state and health for one engine."""

    running: str
    health: str
    reason: str


class SignatureUpdate(TypedDict, total=False):
    """Signature package and update history."""

    current_signature_package_version: str
    last_update_status: str
    last_successful_update_time: str
    last_failed_update_time: str
    last_failed_update_reason: str
    next_update_scheduled_at: str
    current_status: str


class ShowUtdEngineStandardStatusResult(TypedDict, total=False):
    """UTD engine and signature update status."""

    engine_version: str
    profile: str
    system_memory: Memory
    number_of_engines: int
    engines: dict[EngineNumber, Engine]
    overall_system_status: str
    signature_update_status: SignatureUpdate


_SIGNATURE_FIELDS = {
    "Current signature package version": "current_signature_package_version",
    "Last update status": "last_update_status",
    "Last successful update time": "last_successful_update_time",
    "Last failed update time": "last_failed_update_time",
    "Last failed update reason": "last_failed_update_reason",
    "Next update scheduled at": "next_update_scheduled_at",
    "Current status": "current_status",
}


def _engines(lines: Lines, header: str) -> dict[str, Engine]:
    lines.expect("=+")
    engines: dict[str, Engine] = {}
    health_column = header.index("Health")
    reason_column = header.index("Reason")
    while row := lines.take(
        rf"Engine\(#(\d+)\):\s+({CELL})(?:\s+({CELL})(?:\s+(.+))?)?"
    ):
        entry = Engine()
        running, health, reason = row[2], row[3], row[4]
        # A sparse row keeps the remaining values under their headings.
        if row.start(2) >= reason_column:
            running, health, reason = None, None, row[0][row.start(2) :]
        elif row.start(2) >= health_column and row.start(2) - row.end(1) > 3:
            running, health = None, row[2]
            reason = row[0][row.start(3) :] if row[3] else None
        elif health and row.start(3) >= reason_column and row.start(3) - row.end(2) > 1:
            health, reason = None, row[0][row.start(3) :]
        if running and not is_placeholder(running):
            entry["running"] = running
        if health and not is_placeholder(health):
            entry["health"] = health
        if reason and not is_placeholder(reason):
            entry["reason"] = reason
        add(engines, row[1], entry, row[0])
    lines.expect("=+")
    if not engines:
        raise ValueError("Missing engine status rows")
    return engines


def _memory(lines: Lines) -> Memory:
    memory = Memory()
    if value := lines.value(rf"Usage\s*:\s*(\d+(?:\.\d+)?|{PLACEHOLDER})\s*%?"):
        memory["usage_percent"] = float(value)
    if status := lines.value(r"Status\s*:\s*(.+)"):
        memory["status"] = status
    return memory


@register(OS.CISCO_IOSXE, "show utd engine standard status")
class ShowUtdEngineStandardStatusParser(
    BaseParser[
        ShowUtdEngineStandardStatusResult, "ShowUtdEngineStandardStatusResultWithNulls"
    ]
):
    """Parser for 'show utd engine standard status' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowUtdEngineStandardStatusResult:
        """Read optional system, engine, and update sections."""
        lines = Lines(output, "show utd engine standard status")
        result = ShowUtdEngineStandardStatusResult()
        if version := lines.value(r"Engine version\s*:\s*(.+)"):
            result["engine_version"] = version
        if profile := lines.value(r"Profile\s*:\s*(.+)"):
            result["profile"] = profile
        if lines.take(r"System memory\s*:"):
            result["system_memory"] = _memory(lines)
        if (count := lines.number(r"Number of engines\s*:\s*(.+)")) is not None:
            result["number_of_engines"] = count
        if header := lines.take(r"Engine\s+Running\s+Health\s+Reason"):
            result["engines"] = _engines(lines, header[0])
        if status := lines.value(r"Overall system status:\s*(.+)"):
            result["overall_system_status"] = status
        if lines.take("Signature update status:"):
            lines.expect("=+")
            values = read_fields(
                list(lines.rows), _SIGNATURE_FIELDS, set(), strict=True
            )
            result["signature_update_status"] = cast(SignatureUpdate, values)
        else:
            lines.finish()
        if not result:
            raise ValueError("Missing UTD status")
        return result
