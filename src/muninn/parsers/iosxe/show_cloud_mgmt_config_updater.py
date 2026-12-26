"""Parse IOS-XE show cloud-mgmt config updater output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cloud_mgmt_config_updater import (
        ShowCloudMgmtConfigUpdaterResultWithNulls,
    )


StepName = Annotated[str, SchemaDoc("Configuration operation step name.")]


class Step(TypedDict):
    """Status and timing for one step of the latest operation."""

    status: str
    start_time_utc: NotRequired[str]
    result_time_utc: NotRequired[str]
    downloaded_config_location: NotRequired[str]
    running_config_location: NotRequired[str]
    dashboard_status_code: NotRequired[int]
    retry_timeout_seconds: NotRequired[int]
    dashboard_provided: NotRequired[str]
    retry_count: NotRequired[int]
    retry_limit: NotRequired[int]
    retry_time_utc: NotRequired[str]


class Operation(TypedDict):
    """Latest operation and individual step results."""

    name: str
    steps: NotRequired[dict[StepName, Step]]


class ShowCloudMgmtConfigUpdaterResult(TypedDict):
    """Configuration updater state, scheduling, and latest operation."""

    current_state: str
    pending_local_changes: NotRequired[str]
    last_config_save_time_utc: NotRequired[str]
    config_save_scheduled: NotRequired[bool]
    next_config_save_time_utc: NotRequired[str]
    latest_operation: NotRequired[Operation]


def _retry(lines: Lines, step: Step) -> None:
    if timeout := lines.take(rf"retry timeout:\s*(?:(\d+) sec|{PLACEHOLDER}(?: sec)?)"):
        if timeout[1]:
            step["retry_timeout_seconds"] = int(timeout[1])
    if value := lines.value(r"dashboard provided:\s*(.+)"):
        step["dashboard_provided"] = value
    if row := lines.take(rf"retry count:\s*{NUMBER}/{NUMBER}"):
        if row[1]:
            step["retry_count"] = int(row[1])
        if row[2]:
            step["retry_limit"] = int(row[2])
    if value := lines.value(r"retry time\(UTC\):\s*(.+)"):
        step["retry_time_utc"] = value


def _operation(lines: Lines) -> Operation:
    operation = Operation(name=lines.expect(r"[^:]+")[0])
    while lines.rows:
        row = lines.expect(
            r"(Save config|(?:Download|Apply|Get) running config|"
            r"Get presigned url|Upload config):\s*(.+)"
        )
        step = Step(status=row[2])
        add(operation.setdefault("steps", {}), row[1], step, row[0])
        if value := lines.value(r"start time\(UTC\):\s*(.+)"):
            step["start_time_utc"] = value
        if value := lines.value(r"result time\(UTC\):\s*(.+)"):
            step["result_time_utc"] = value
        if value := lines.value(r"Downloaded config location:\s*(.+)"):
            step["downloaded_config_location"] = value
        if value := lines.value(r"Running config location:\s*(.+)"):
            step["running_config_location"] = value
        if (code := lines.number(r"dashboard status code:\s*(.+)")) is not None:
            step["dashboard_status_code"] = code
        _retry(lines, step)
    return operation


@register(OS.CISCO_IOSXE, "show cloud-mgmt config updater")
class ShowCloudMgmtConfigUpdaterParser(
    BaseParser[
        ShowCloudMgmtConfigUpdaterResult, "ShowCloudMgmtConfigUpdaterResultWithNulls"
    ]
):
    """Parse show cloud-mgmt config updater on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowCloudMgmtConfigUpdaterResult:
        """Read show cloud-mgmt config updater output."""
        lines = Lines(output, "show cloud-mgmt config updater")
        lines.expect("Config Updater")
        lines.take("-+")
        state = lines.expect(r"Current state:\s*(.+)")
        result = ShowCloudMgmtConfigUpdaterResult(current_state=state[1])
        if value := lines.value(r"\*\*Pending local changes:\s*(.+)\*\*"):
            result["pending_local_changes"] = value
        if value := lines.value(r"Last config save time\(UTC\):\s*(.+)"):
            result["last_config_save_time_utc"] = value
        if lines.take(r"No config save scheduled\."):
            result["config_save_scheduled"] = False
        elif lines.take(r"Next config save is scheduled\."):
            result["config_save_scheduled"] = True
        if value := lines.value(r"Next config save time\(UTC\):\s*(.+)"):
            result["next_config_save_time_utc"] = value
        if lines.take("Latest operation"):
            lines.expect("-+")
            if not lines.take(PLACEHOLDER):
                result["latest_operation"] = _operation(lines)
        lines.finish()
        return result
