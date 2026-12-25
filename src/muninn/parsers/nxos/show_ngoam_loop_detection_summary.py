"""Parse 'show ngoam loop-detection summary' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fabric import Field, cli_lines, read_fields, reported

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ngoam_loop_detection_summary import (
        ShowNgoamLoopDetectionSummaryResultWithNulls,
    )


class Window(TypedDict, total=False):
    """Scheduled start time and printed countdown."""

    start: str
    remaining_seconds: int


class ShowNgoamLoopDetectionSummaryResult(TypedDict, total=False):
    """Loop detection configuration, counters, and upcoming windows."""

    loop_detection: Required[str]
    periodic_probe_interval: int
    port_recovery_interval: int
    number_of_vlans: int
    number_of_ports: int
    number_of_loops: int
    number_of_ports_blocked: int
    number_of_vlans_disabled: int
    number_of_ports_disabled: int
    total_probes_sent: int
    total_probes_received: int
    next_probe_window: Window
    next_recovery_window: Window


def _window(value: str) -> Window | None:
    match = re.fullmatch(r"(.+) \((.+) seconds\)", value)
    if not match:
        raise ValueError(value)
    window = Window()
    if reported(match[1]):
        window["start"] = match[1]
    if reported(match[2]):
        window["remaining_seconds"] = int(match[2])
    return window or None


_FIELDS: dict[str, Field] = {
    "Loop detection": ("loop_detection", str),
    "Periodic probe interval": ("periodic_probe_interval", int),
    "Port recovery interval": ("port_recovery_interval", int),
    "Number of vlans": ("number_of_vlans", int),
    "Number of ports": ("number_of_ports", int),
    "Number of loops": ("number_of_loops", int),
    "Number of ports blocked": ("number_of_ports_blocked", int),
    "Number of vlans disabled": ("number_of_vlans_disabled", int),
    "Number of ports disabled": ("number_of_ports_disabled", int),
    "Total number of probes sent": ("total_probes_sent", int),
    "Total number of probes received": ("total_probes_received", int),
    "Next probe window start": ("next_probe_window", _window),
    "Next recovery window start": ("next_recovery_window", _window),
}


@register(OS.CISCO_NXOS, "show ngoam loop-detection summary")
class ShowNgoamLoopDetectionSummaryParser(
    BaseParser[
        ShowNgoamLoopDetectionSummaryResult,
        "ShowNgoamLoopDetectionSummaryResultWithNulls",
    ]
):
    """Parse 'show ngoam loop-detection summary' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowNgoamLoopDetectionSummaryResult:
        """Read counters without inferring units for the configured intervals."""
        fields = read_fields(
            [line for line in cli_lines(output) if line.strip()], _FIELDS
        )
        if "loop_detection" not in fields:
            raise ValueError("Missing loop detection state")
        return cast(ShowNgoamLoopDetectionSummaryResult, fields)
