"""Parse IOS-XE QFP datapath timer and heartbeat statistics."""

from collections import deque
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, is_placeholder
from ._qfp_datapath import read_counts, read_row
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_datapath_infrastructure_time_basic import (  # noqa: E501
        ShowQfpDatapathTimeBasicResultWithNulls,
    )


class ShowQfpDatapathTimeBasicResult(TypedDict, total=False):
    """Timer and heartbeat values in the units printed by the CLI."""

    timers_active: int
    timers_popped: int
    timers_new_thread_started: int
    timer_events_received: int
    sysup_time: int
    heartbeat_expected_sequence: str
    time_hb_serial: int
    time_hb_errors: int
    hb_input: int
    hb_output: int
    tick_limit: int
    overflow: int
    pending: int
    ppe_timer_hb_max_tick: int


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active datapath infrastructure time basic",
)
class ShowQfpDatapathTimeBasicParser(
    BaseParser[
        ShowQfpDatapathTimeBasicResult, "ShowQfpDatapathTimeBasicResultWithNulls"
    ]
):
    """Parse QFP datapath timer and heartbeat statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpDatapathTimeBasicResult:
        """Read datapath timer and heartbeat statistics from the CLI output."""
        rows = deque(cli_lines(output))
        read_row(rows, "Time Information")
        values: dict[str, int | str] = {}
        values.update(
            read_counts(
                rows,
                (rf"timers active {NUMBER}", "timers_active"),
                (rf"timers popped {NUMBER}", "timers_popped"),
                (rf"timers new thread started {NUMBER}", "timers_new_thread_started"),
                (rf"timer events received {NUMBER}", "timer_events_received"),
                (rf"sysup time {NUMBER}", "sysup_time"),
            )
        )
        if rows and rows[0].startswith("heartbeat"):
            sequence = read_row(rows, r"heartbeat expected seq# (.+)")
            if not is_placeholder(sequence[1]):
                values["heartbeat_expected_sequence"] = sequence[1]
        values.update(
            read_counts(
                rows,
                (rf"time hb searial {NUMBER}", "time_hb_serial"),
                (rf"time hb errors {NUMBER}", "time_hb_errors"),
                (
                    rf"HB input {NUMBER} output {NUMBER} tick limit {NUMBER}",
                    "hb_input",
                    "hb_output",
                    "tick_limit",
                ),
                (rf"overflow {NUMBER} pending {NUMBER}", "overflow", "pending"),
                (rf"PPE timer HB max tick {NUMBER}", "ppe_timer_hb_max_tick"),
            )
        )
        if rows:
            raise ValueError(f"Unexpected timer row: {rows[0]}")
        if not values:
            raise ValueError("Missing time information")
        return cast(ShowQfpDatapathTimeBasicResult, values)
