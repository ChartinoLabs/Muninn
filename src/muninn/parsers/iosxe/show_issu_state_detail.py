"""Parse IOS-XE 'show issu state detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_platform import SlotId
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines
from muninn.parsers.iosxe.show_issu_rollback_timer import (
    IssuReport,
    read_progress,
    read_rollback,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_issu_state_detail import (
        ShowIssuStateDetailResultWithNulls,
    )


CheckName = Annotated[str, SchemaDoc("ISSU system check name.")]
ImageName = Annotated[str, SchemaDoc("Added image name.")]
Operation = Annotated[str, SchemaDoc("Completed operation including its location.")]


class SystemCheck(TypedDict, total=False):
    """Readiness check status."""

    status: str


class AddedImage(TypedDict, total=False):
    """Reported image compatibility."""

    compatible: str


class CompletedOperation(TypedDict, total=False):
    """Start time of a completed operation."""

    start_time: str


class SlotState(TypedDict, total=False):
    """Route processor state and boot settings for a slot."""

    rp_state: str
    issu_state: str
    boot_variable: str
    operating_mode: str
    primary_version: str
    secondary_version: str
    current_version: str
    variable_store: str


class ShowIssuStateDetailResult(IssuReport, total=False):
    """ISSU readiness, slot details, and upgrade progress."""

    slots: dict[SlotId, SlotState]
    current_issu_status: str
    previous_issu_operation: str
    system_checks: dict[CheckName, SystemCheck]
    operation_in_progress: bool
    slot_being_modified: str
    loadversion_time: str
    loadversion_terminal: str
    original_rollback_image: str
    running_image: str
    operating_mode: str
    terminal_state: str
    notes: str
    added_images: dict[ImageName, AddedImage]
    operation_type: str
    install_type: str
    current_state: str
    last_operation: str
    completed_operations: dict[Operation, CompletedOperation]
    state_transition: list[str]
    auto_abort_timer: str
    abort_reason: str


_SLOT_LABELS = {
    "RP State": "rp_state",
    "ISSU State": "issu_state",
    "Boot Variable": "boot_variable",
    "Operating Mode": "operating_mode",
    "Primary Version": "primary_version",
    "Secondary Version": "secondary_version",
    "Current Version": "current_version",
    "Variable Store": "variable_store",
}


def _slots(lines: Lines) -> dict[str, SlotState]:
    slots: dict[str, SlotState] = {}
    while slot := lines.take(r"Slot\s*=\s*(\S+)"):
        fields: dict[str, str] = {}
        while lines.rows and not lines.next_line.startswith("Slot"):
            row = lines.expect(r"([^=]+?)\s*=\s*(.*)")
            if row[1] not in _SLOT_LABELS:
                raise ValueError(f"Unexpected slot field: {row[0]}")
            add(fields, _SLOT_LABELS[row[1]], row[2], row[0])
        if not fields:
            raise ValueError(f"Missing slot state: {slot[0]}")
        entry = {key: val for key, val in fields.items() if not is_placeholder(val)}
        add(slots, slot[1], cast(SlotState, entry), slot[0])
    return slots


_TABLE_END = re.compile(r"=|[\w ]+:(?:\s|$)")


def _state_lines(body: str) -> Lines:
    """Keep table padding for blank cells and indented continuations."""
    rows = []
    in_table = False
    for raw in body.expandtabs().splitlines():
        row = raw.strip()
        if not row:
            continue
        if re.fullmatch("-+", row):
            in_table = True
        elif _TABLE_END.match(row):
            in_table = False
        elif in_table:
            row = raw
        rows.append(row)
    return Lines.from_rows(rows)


def _table_row(lines: Lines, column: int) -> tuple[str, str, str]:
    line = lines.rows.popleft()
    if (
        len(line) >= column - 1
        and " " not in line[column - 1 :]
        and lines.next_line.startswith(" " * column)
    ):
        line += " " + lines.rows.popleft().strip()
    # A name can overrun its column. Keep the full status after its separator.
    row = re.fullmatch(rf"(.{{{column - 1},}}?)\s+(.*)", line)
    if not row or not re.fullmatch(r"\S+(?: \S+)*", row[1].rstrip()):
        raise ValueError(f"Invalid table row: {line}")
    return row[1].rstrip(), row[2].strip(), line


def _table(lines: Lines, header: str, *, timed: bool = False) -> dict[str, str]:
    column = lines.expect(header).start(1)
    lines.expect("-+")
    values: dict[str, str] = {}
    while lines.rows and not _TABLE_END.match(lines.next_line):
        name, value, line = _table_row(lines, column)
        if (
            timed
            and value
            and not re.fullmatch(
                rf"\d{{4}}-\d\d-\d\d:\d\d:\d\d:\d\d|{PLACEHOLDER}", value
            )
        ):
            raise ValueError(f"Invalid start time: {line}")
        add(values, name, value, line)
    if not values:
        raise ValueError(f"Missing rows for {header}: {lines.next_line}")
    return values


def _read_status(lines: Lines, result: ShowIssuStateDetailResult) -> None:
    if value := lines.value(r"Current ISSU Status:\s+(.+)"):
        result["current_issu_status"] = value
    if value := lines.value(r"Previous ISSU Operation:\s+(.+)"):
        result["previous_issu_operation"] = value
    if lines.take("=+"):
        checks = _table(lines, r"System Check\s+(Status)")
        result["system_checks"] = {
            name: SystemCheck()
            if is_placeholder(status)
            else SystemCheck(status=status)
            for name, status in checks.items()
        }
        lines.expect("=+")
    if lines.take("No ISSU operation is in progress"):
        result["operation_in_progress"] = False


def _read_operation(lines: Lines, result: ShowIssuStateDetailResult) -> None:
    if lines.take("Added Image:"):
        images = _table(lines, r"Name\s+(Compatible)")
        result["added_images"] = {
            name: AddedImage()
            if is_placeholder(value)
            else AddedImage(compatible=value)
            for name, value in images.items()
        }
    if value := lines.value(r"Operation type\s*:\s+(.+)"):
        result["operation_type"] = value
    if value := lines.value(r"Install type\s*:\s+(.+)"):
        result["install_type"] = value
    if value := lines.value(r"Current state\s*:\s+(.+)"):
        result["current_state"] = value
    if value := lines.value(r"Last operation:\s+(.+)"):
        result["last_operation"] = value
    if lines.take("Completed operations:"):
        operations = _table(lines, r"Operation\s+(Start time)", timed=True)
        result["completed_operations"] = {
            name: CompletedOperation()
            if is_placeholder(time)
            else CompletedOperation(start_time=time)
            for name, time in operations.items()
        }
    if value := lines.value(r"State transition:\s+(.+)"):
        result["state_transition"] = value.split(" -> ")
    if value := lines.value(r"Auto abort timer:\s+(.+)"):
        result["auto_abort_timer"] = value
    if value := lines.value(r"Abort Reason:\s+(.+)"):
        result["abort_reason"] = value


def _read_loadversion(lines: Lines, result: ShowIssuStateDetailResult) -> None:
    if value := lines.value(r"Slot being modified:\s+(.+)"):
        result["slot_being_modified"] = value
    if value := lines.value(r"Loadversion time:\s+(.+)"):
        time, _, terminal = value.partition(" on ")
        if not is_placeholder(time):
            result["loadversion_time"] = time
        if not is_placeholder(terminal):
            result["loadversion_terminal"] = terminal


def _read_images(lines: Lines, result: ShowIssuStateDetailResult) -> None:
    if value := lines.value(r"Original \(rollback\) image:\s+(.+)"):
        result["original_rollback_image"] = value
    if value := lines.value(r"Running image:\s+(.+)"):
        result["running_image"] = value
    if value := lines.value(r"Operating mode:\s+(.+)"):
        mode, _, state = value.partition(", terminal state ")
        if not is_placeholder(mode):
            result["operating_mode"] = mode
        if not is_placeholder(state):
            result["terminal_state"] = state
    if value := lines.value(r"Notes:\s+(.+)"):
        result["notes"] = value


@register(OS.CISCO_IOSXE, "show issu state detail")
class ShowIssuStateDetailParser(
    BaseParser[ShowIssuStateDetailResult, "ShowIssuStateDetailResultWithNulls"]
):
    """Read slot reports and system-wide ISSU status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIssuStateDetailResult:
        """Read progress messages followed by the reported state sections."""
        lines = _state_lines(command_body(output, cls.command))
        result = ShowIssuStateDetailResult()
        read_progress(lines, result)
        if slots := _slots(lines):
            result["slots"] = slots
        else:
            _read_status(lines, result)
            _read_loadversion(lines, result)
            _read_operation(lines, result)
            read_rollback(lines, result)
            _read_images(lines, result)
        lines.finish()
        if not result:
            raise ValueError("Missing ISSU state")
        return result
