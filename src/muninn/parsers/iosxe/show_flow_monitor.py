"""Parse IOS-XE show flow monitor output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._command_output import command_body
from ._fields import is_placeholder, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_flow_monitor import ShowFlowMonitorResultWithNulls

MonitorName = Annotated[str, SchemaDoc("Flow monitor name.")]


class Cache(TypedDict):
    """Monitor cache parameters."""

    type: NotRequired[str]
    status: NotRequired[str]
    size_entries: NotRequired[int]
    inactive_timeout_seconds: NotRequired[int]
    active_timeout_seconds: NotRequired[int]
    trans_end_aging: NotRequired[str]


class Monitor(TypedDict):
    """Record, exporter and cache for a monitor."""

    description: NotRequired[str]
    flow_record: NotRequired[str]
    flow_exporter: NotRequired[str]
    cache: NotRequired[Cache]


class ShowFlowMonitorResult(TypedDict):
    """Monitors by name."""

    monitors: dict[MonitorName, Monitor]


_LABELS: dict[str, str] = {
    name: name.lower().replace(" ", "_")
    for name in (
        "Description",
        "Flow Record",
        "Flow Exporter",
        "Type",
        "Status",
        "Size",
        "Inactive Timeout",
        "Active Timeout",
        "Trans end aging",
    )
}


def _monitor(lines: list[str], *, strict: bool) -> Monitor:
    rows = [line for line in lines if line.strip() != "Cache:"]
    fields = read_fields(rows, _LABELS, set(), strict=strict)
    if not fields:
        raise ValueError("Empty flow monitor")
    cache: dict[str, str | int] = {}
    for key in ("type", "status", "trans_end_aging"):
        if key in fields:
            cache[key] = fields.pop(key)
    for key, target, suffix in (
        ("size", "size_entries", " entries"),
        ("inactive_timeout", "inactive_timeout_seconds", " secs"),
        ("active_timeout", "active_timeout_seconds", " secs"),
    ):
        if key in fields:
            value = str(fields.pop(key)).removesuffix(suffix).strip()
            if not is_placeholder(value):
                cache[target] = int(value)
    entry = cast(Monitor, fields)
    if cache:
        entry["cache"] = cast(Cache, cache)
    return entry


@register(OS.CISCO_IOSXE, "show flow monitor all")
@register(OS.CISCO_IOSXE, r"show flow monitor")
class ShowFlowMonitorParser(
    BaseParser[ShowFlowMonitorResult, "ShowFlowMonitorResultWithNulls"]
):
    """Parse flow monitor data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowFlowMonitorResult:
        """Extract the reported values."""
        # Unqualified output also belongs to the released, tolerant command.
        strict = bool(
            re.match(
                r"(?:\S+[>#]\s*)?show flow monitor all\s*$", output.strip(), re.I | re.M
            )
        )
        output = command_body(output, "show flow monitor(?: all)?")
        monitors: dict[str, Monitor] = {}
        for block in re.split(r"(?m)^[ \t]*Flow Monitor ", output)[1:]:
            header, *lines = block.splitlines()
            name = header.strip().removesuffix(":")
            if not name or name in monitors:
                raise ValueError(f"Invalid monitor {header}")
            monitors[name] = _monitor(lines, strict=strict)
        if not monitors:
            raise ValueError("No monitors")
        return ShowFlowMonitorResult(monitors=monitors)
