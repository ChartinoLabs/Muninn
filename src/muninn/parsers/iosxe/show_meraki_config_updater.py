"""Parse IOS-XE show meraki config updater output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import add, blocks, cli_lines, is_placeholder, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_meraki_config_updater import (
        ShowMerakiConfigUpdaterResultWithNulls,
    )


StepName = Annotated[str, SchemaDoc("Step in the latest Meraki operation.")]


class UpdateStep(TypedDict):
    """Status, timestamps and optional dashboard retry information."""

    status: NotRequired[str]
    start_time_utc: NotRequired[str]
    result_time_utc: NotRequired[str]
    running_config_location: NotRequired[str]
    downloaded_config_location: NotRequired[str]
    dashboard_status_code: NotRequired[int]
    retry_timeout_seconds: NotRequired[int]
    dashboard_provided: NotRequired[str]
    retry_count: NotRequired[int]
    retry_limit: NotRequired[int]
    retry_time_utc: NotRequired[str]


class LatestOperation(TypedDict):
    """Named operation and its individual steps."""

    name: str
    steps: NotRequired[dict[StepName, UpdateStep]]


class ShowMerakiConfigUpdaterResult(TypedDict):
    """Meraki configuration schedule and latest operation."""

    current_state: str
    pending_local_changes: NotRequired[str]
    local_config_change_count: NotRequired[int]
    last_local_config_change_utc: NotRequired[str]
    last_config_save_time_utc: NotRequired[str]
    config_save_scheduled: NotRequired[bool]
    next_config_save_time_utc: NotRequired[str]
    latest_operation: NotRequired[LatestOperation]


_LABELS = {
    "Current state": "current_state",
    "Pending local changes": "pending_local_changes",
    "Local config change count": "local_config_change_count",
    "Last local config change(UTC)": "last_local_config_change_utc",
    "Last config save time(UTC)": "last_config_save_time_utc",
    "Next config save time(UTC)": "next_config_save_time_utc",
}
_SCHEDULE = {"No config save scheduled.": False, "Next config save is scheduled.": True}
_DETAILS = {
    "start time(UTC)": "start_time_utc",
    "result time(UTC)": "result_time_utc",
    "Running config location": "running_config_location",
    "Downloaded config location": "downloaded_config_location",
    "dashboard status code": "dashboard_status_code",
    "retry timeout": "retry_timeout_seconds",
    "dashboard provided": "dashboard_provided",
    "retry count": "retry_count",
    "retry time(UTC)": "retry_time_utc",
}


def _step(header: re.Match[str], rows: list[str]) -> UpdateStep:
    fields = read_fields(
        rows,
        _DETAILS,
        {"dashboard_status_code", "retry_timeout_seconds"},
        strict=True,
        units={"retry_timeout_seconds": "sec"},
    )
    if "retry_count" in fields:
        retry = str(fields.pop("retry_count"))
        if not (counts := re.fullmatch(rf"({NUMBER})/({NUMBER})", retry)):
            raise ValueError(f"Invalid retry count: {retry}")
        if counts[1].isdecimal():
            fields["retry_count"] = int(counts[1])
        if counts[2].isdecimal():
            fields["retry_limit"] = int(counts[2])
    if not is_placeholder(header[2]):
        fields["status"] = header[2]
    return cast(UpdateStep, fields)


def _operation(rows: list[str]) -> LatestOperation | None:
    if not rows:
        raise ValueError("Missing latest operation")
    name = rows[0].strip()
    if is_placeholder(name):
        if len(rows) > 1:
            raise ValueError(f"Unexpected row after {name}: {rows[1]}")
        return None
    if ":" in name:
        raise ValueError(f"Invalid operation: {name}")
    operation = LatestOperation(name=name)
    steps: dict[str, UpdateStep] = {}
    # Step headings align with the operation name. Details are indented further.
    indent = len(rows[0]) - len(name)
    for header, details in blocks(rows[1:], rf"\s{{{indent}}}(\S[^:]*):\s*(\S.*)"):
        add(steps, header[1].rstrip(), _step(header, details), header[0])
    if steps:
        operation["steps"] = steps
    return operation


def _status(rows: list[str]) -> ShowMerakiConfigUpdaterResult:
    labels = []
    scheduled = None
    for row in rows:
        line = row.strip().removeprefix("**").removesuffix("**")
        if line in _SCHEDULE:
            if scheduled is not None:
                raise ValueError(f"Duplicate save schedule: {line}")
            scheduled = _SCHEDULE[line]
        else:
            labels.append(line)
    fields = read_fields(labels, _LABELS, {"local_config_change_count"}, strict=True)
    if "current_state" not in fields:
        raise ValueError("Missing updater state")
    result = cast(ShowMerakiConfigUpdaterResult, fields)
    if scheduled is not None:
        result["config_save_scheduled"] = scheduled
    return result


@register(OS.CISCO_IOSXE, "show meraki config updater")
class ShowMerakiConfigUpdaterParser(
    BaseParser[ShowMerakiConfigUpdaterResult, "ShowMerakiConfigUpdaterResultWithNulls"]
):
    """Parse show meraki config updater."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowMerakiConfigUpdaterResult:
        """Read the CLI output."""
        lines = [
            row
            for row in cli_lines(output, aligned=True)
            if not SEPARATOR_DASH_RE.fullmatch(row.strip())
        ]
        if not lines or lines[0].strip() != "Config Updater":
            raise ValueError(f"Expected Config Updater: {lines[:1]}")
        for i, row in enumerate(lines[1:], start=1):
            if row.strip() == "Latest operation":
                result = _status(lines[1:i])
                if operation := _operation(lines[i + 1 :]):
                    result["latest_operation"] = operation
                return result
        return _status(lines[1:])
