"""Parser for 'show redundancy state' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import CpuLoad, cpu_load

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_redundancy_state import (
        ShowRedundancyStateResultWithNulls,
    )


class ShowRedundancyStateResult(TypedDict):
    """Schema for 'show redundancy state' parsed output."""

    my_state: str
    peer_state: str
    mode: str
    unit: str
    unit_id: int
    redundancy_mode_operational: str
    redundancy_mode_configured: str
    redundancy_state: str
    maintenance_mode: NotRequired[str]
    manual_swact: str
    communications: str
    communications_reason: NotRequired[str]
    client_count: int
    client_notification_tmr_milliseconds: int
    rf_debug_mask: NotRequired[str]
    my_state_code: NotRequired[int]
    peer_state_code: NotRequired[int]
    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    keep_alive_tmr_milliseconds: NotRequired[int]
    keep_alive_count: NotRequired[int]
    keep_alive_threshold: NotRequired[int]
    current_client: NotRequired[str]
    progression_elapsed_ms: NotRequired[int]
    progression_history: NotRequired[str]


# Communications has a special 'reason' group so is handled separately.
_COMMUNICATIONS_RE = re.compile(
    r"^\s*Communications\s*=\s*(?P<value>\S+)"
    r"(?:\s+Reason:\s*(?P<reason>.+))?$",
    re.IGNORECASE,
)

# Pattern table: (compiled regex, field name, type converter).
# Each regex must have a named group 'value'.
_PATTERNS: tuple[tuple[re.Pattern[str], str, type], ...] = (
    (
        re.compile(
            r"^\s*my\s+state\s*=\s*(?P<code>\d+)\s*-(?P<value>.+)$", re.IGNORECASE
        ),
        "my_state",
        str,
    ),
    (
        re.compile(
            r"^\s*peer\s+state\s*=\s*(?P<code>\d+)\s*-(?P<value>.+)$", re.IGNORECASE
        ),
        "peer_state",
        str,
    ),
    (
        re.compile(r"^\s*peer\s+state\s*=\s*(?P<value>\S.*)$"),
        "peer_state",
        str,
    ),
    (
        re.compile(r"^\s*Mode\s*=\s*(?P<value>.+)$"),
        "mode",
        str,
    ),
    (
        re.compile(r"^\s*Unit\s*=\s*(?P<value>.+)$"),
        "unit",
        str,
    ),
    (
        re.compile(r"^\s*Unit\s+ID\s*=\s*(?P<value>\d+)$"),
        "unit_id",
        int,
    ),
    (
        re.compile(
            r"^\s*Redundancy\s+Mode\s+\(Operational\)\s*=\s*(?P<value>.+)$",
            re.IGNORECASE,
        ),
        "redundancy_mode_operational",
        str,
    ),
    (
        re.compile(
            r"^\s*Redundancy\s+Mode\s+\(Configured\)\s*=\s*(?P<value>.+)$",
            re.IGNORECASE,
        ),
        "redundancy_mode_configured",
        str,
    ),
    (
        re.compile(r"^\s*Redundancy\s+State\s*=\s*(?P<value>.+)$", re.IGNORECASE),
        "redundancy_state",
        str,
    ),
    (
        re.compile(r"^\s*Maintenance\s+Mode\s*=\s*(?P<value>.+)$", re.IGNORECASE),
        "maintenance_mode",
        str,
    ),
    (
        re.compile(r"^\s*Manual\s+Swact\s*=\s*(?P<value>.+)$", re.IGNORECASE),
        "manual_swact",
        str,
    ),
    (
        re.compile(r"^\s*client\s+count\s*=\s*(?P<value>\d+)$", re.IGNORECASE),
        "client_count",
        int,
    ),
    (
        re.compile(
            r"^\s*client_notification_TMR\s*=\s*"
            r"(?P<value>\d+)\s*milliseconds$",
            re.IGNORECASE,
        ),
        "client_notification_tmr_milliseconds",
        int,
    ),
    (
        re.compile(r"^\s*RF\s+debug\s+mask\s*=\s*(?P<value>\S+)\s*$", re.IGNORECASE),
        "rf_debug_mask",
        str,
    ),
)


_EXTRA = {
    "keep_alive TMR": ("keep_alive_tmr_milliseconds", int),
    "keep_alive count": ("keep_alive_count", int),
    "keep_alive threshold": ("keep_alive_threshold", int),
    "Current client in progression": ("current_client", str),
    "Time since client was sent progression (ms)": ("progression_elapsed_ms", int),
    "History for this client progression": ("progression_history", str),
}


def _additional_fields(line: str, result: dict[str, str | int | CpuLoad]) -> None:
    label, sep, value = line.partition("=")
    label = label.strip()
    if sep and label in _EXTRA:
        key, convert = _EXTRA[label]
        value = value.strip()
        if label == "keep_alive TMR":
            value = value.removesuffix(" milliseconds")
        # Older reports may use nonnumeric wording for optional counters.
        if value.lower() not in {"", "-", "none", "n/a"} and (
            convert is str or value.isdecimal()
        ):
            result[key] = convert(value)
    elif line.startswith("Load for "):
        if load := cpu_load(line.removeprefix("Load for ")):
            result["load"] = load
    elif line.startswith("Time source is "):
        result["time_source"] = line.removeprefix("Time source is ")


@register(OS.CISCO_IOSXE, "show redundancy states")
@register(OS.CISCO_IOSXE, "show redundancy state")
class ShowRedundancyStateParser(
    BaseParser[ShowRedundancyStateResult, "ShowRedundancyStateResultWithNulls"]
):
    """Parser for 'show redundancy state' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyStateResult:
        """Parse 'show redundancy state' output.

        Args:
            output: Raw CLI output from 'show redundancy state' command.

        Returns:
            Parsed redundancy state data.

        Raises:
            ValueError: If required fields cannot be parsed from the output.
        """
        result: dict[str, str | int | CpuLoad] = {}

        for line in output.splitlines():
            _try_pattern_table(line, result)
            _additional_fields(line.strip(), result)
            _try_communications(line, result)

        _validate_required_fields(result)
        return cast(ShowRedundancyStateResult, result)


def _try_pattern_table(line: str, result: dict[str, str | int | CpuLoad]) -> None:
    """Match line against the pattern table and store any hit."""
    for pattern, field, converter in _PATTERNS:
        match = pattern.match(line)
        if match:
            value = match.group("value").strip()
            if field == "peer_state" and "code" not in match.groupdict():
                result.setdefault(field, value)
                return
            result[field] = converter(value)
            if "code" in match.groupdict():
                result[f"{field}_code"] = int(match["code"])
            return


def _try_communications(line: str, result: dict[str, str | int | CpuLoad]) -> None:
    """Handle the communications line which has an optional reason group."""
    if "communications" in result:
        return
    match = _COMMUNICATIONS_RE.match(line)
    if match:
        result["communications"] = match.group("value").strip()
        if match.group("reason"):
            result["communications_reason"] = match.group("reason").strip()


def _validate_required_fields(result: dict[str, str | int | CpuLoad]) -> None:
    """Validate that all required fields were parsed."""
    required = (
        "my_state",
        "peer_state",
        "mode",
        "unit",
        "unit_id",
        "redundancy_mode_operational",
        "redundancy_mode_configured",
        "redundancy_state",
        "manual_swact",
        "communications",
        "client_count",
        "client_notification_tmr_milliseconds",
    )
    missing = [f for f in required if f not in result]
    if missing:
        msg = f"Missing required fields: {', '.join(missing)}"
        raise ValueError(msg)
