"""Parse IOS-XE 'show issu rollback-timer' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_issu_rollback_timer import (
        ShowIssuRollbackTimerResultWithNulls,
    )


class Rollback(TypedDict, total=False):
    """Rollback state and the reported reason or remaining time."""

    state: str
    reason: str
    time_before_rollback: str


class IssuReport(TypedDict, total=False):
    """Progress messages and rollback details shared by ISSU reports."""

    local_locks_acquired: list[str]
    installation_state_synchronized: bool
    rollback: Rollback


class ShowIssuRollbackTimerResult(IssuReport, total=False):
    """Rollback timer details, including the separate process and time fields."""

    rollback_process_state: str
    configured_rollback_time: str


def read_progress(lines: Lines, result: IssuReport) -> None:
    """Match each start message to its completion on the same location."""
    while lines.rows:
        if row := lines.take(r"--- Starting local lock acquisition on (.+) ---"):
            locks = result.setdefault("local_locks_acquired", [])
            if row[1] in locks:
                raise ValueError(f"Repeated lock acquisition: {row[0]}")
            lines.expect(rf"Finished local lock acquisition on {re.escape(row[1])}")
            locks.append(row[1])
        elif sync := lines.take("--- Starting installation state synchronization ---"):
            if "installation_state_synchronized" in result:
                raise ValueError(f"Repeated synchronization: {sync[0]}")
            lines.expect("Finished installation state synchronization")
            result["installation_state_synchronized"] = True
        else:
            break


def read_rollback(lines: Lines, result: IssuReport) -> None:
    """Read the rollback line common to the timer and slot detail layouts."""
    if not (value := lines.value(r"Rollback:\s+(.+)")):
        return
    state, _, detail = value.partition(", ")
    rollback = Rollback()
    if not is_placeholder(state):
        rollback["state"] = state
    if detail.startswith("remaining time before rollback:"):
        time = detail.partition(":")[2].strip()
        if not is_placeholder(time):
            rollback["time_before_rollback"] = time
    elif not is_placeholder(detail):
        rollback["reason"] = detail
    if rollback:
        result["rollback"] = rollback


@register(OS.CISCO_IOSXE, "show issu rollback-timer")
class ShowIssuRollbackTimerParser(
    BaseParser[ShowIssuRollbackTimerResult, "ShowIssuRollbackTimerResultWithNulls"]
):
    """Read ISSU rollback status and configured time."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIssuRollbackTimerResult:
        """Some replies end after the local lock acquisition."""
        lines = Lines(command_body(output, rf"#?{cls.command}"))
        result = ShowIssuRollbackTimerResult()
        read_progress(lines, result)
        read_rollback(lines, result)
        if state := lines.value(r"Rollback Process State\s*=\s*(.+)"):
            result["rollback_process_state"] = state
        if time := lines.value(r"Configured Rollback Time\s*=\s*(.+)"):
            result["configured_rollback_time"] = time
        lines.finish()
        if not result:
            raise ValueError("Missing ISSU rollback information")
        return result
