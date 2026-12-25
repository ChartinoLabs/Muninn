"""Parser for 'show license eventlog' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import UNSET
from ._command_output import command_body
from ._fields import CpuLoad, add, cpu_load

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_eventlog import (
        ShowLicenseEventlogResultWithNulls,
    )

# Matches the event log header line.
_HEADER_RE = re.compile(r"^\s*\*{4}\s*Event\s+Log\s*\*{4}\s*$")

# Matches the start of an event line:
#   2021-09-10 14:03:56.089 UTC SAEVT_READY
_EVENT_START_RE = re.compile(
    r"^\s*(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<timezone>\S+)\s+"
    r"(?P<event_type>\S+)"
    r"(?:\s+(?P<attrs_start>.+))?\s*$"
)

# Matches key="value" pairs within the attributes portion.
_KV_RE = re.compile(r'(?P<key>\w+)="(?P<value>[^"]*)"')

# Matches an unquoted key=value pair (e.g. count=0 without quotes).
_KV_UNQUOTED_RE = re.compile(r"(?P<key>\w+)=(?P<value>\S+)")


_ATTRIBUTE = re.compile(r'(\w+)=(?:"([^"]*)"|([^"\s]+))(?:\s+|$)')


AttributeName = Annotated[
    str, SchemaDoc("Event attribute name before the equals sign.")
]


class EventEntry(TypedDict):
    """Schema for a single event log entry."""

    timestamp: str
    timezone: str
    event_type: str
    attributes: NotRequired[dict[AttributeName, str]]


class ShowLicenseEventlogResult(TypedDict):
    """Schema for 'show license eventlog' parsed output."""

    events: list[EventEntry]
    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]


def _parse_attributes(text: str) -> dict[str, str]:
    """Extract key=value pairs from an attribute string.

    Handles both quoted (key="value") and unquoted (key=value) forms.
    """
    attrs: dict[str, str] = {}
    for match in _KV_RE.finditer(text):
        attrs[match.group("key")] = match.group("value")
    # If no quoted matches found, try unquoted form.
    if not attrs:
        for match in _KV_UNQUOTED_RE.finditer(text):
            attrs[match.group("key")] = match.group("value")
    return attrs


def _log_attributes(text: str) -> dict[str, str]:
    """Read every attribute in the load-prefixed layout."""
    attrs: dict[str, str] = {}
    pos = 0
    while pos < len(text):
        match = _ATTRIBUTE.match(text, pos)
        if not match:
            raise ValueError(f"Invalid event attributes: {text}")
        value = match[2] if match[2] is not None else match[3]
        if value and value.casefold() not in UNSET:
            add(attrs, match[1], value, text)
        pos = match.end()
    return attrs


def _preamble(lines: list[str], result: ShowLicenseEventlogResult) -> None:
    if lines and lines[0].startswith("Load for "):
        line = lines.pop(0)
        load = cpu_load(line.removeprefix("Load for "))
        if load:
            result["load"] = load
    if lines and lines[0].startswith("Time source is "):
        result["time_source"] = lines.pop(0).removeprefix("Time source is ")


@register(OS.CISCO_IOSXE, "show license eventlog 2")
@register(OS.CISCO_IOSXE, "show license eventlog")
class ShowLicenseEventlogParser(
    BaseParser[ShowLicenseEventlogResult, "ShowLicenseEventlogResultWithNulls"]
):
    """Parser for 'show license eventlog' on IOS-XE.

    Parses the Smart Licensing event log which contains timestamped
    entries with event types and optional key-value attributes.
    Events may span multiple lines due to terminal-width wrapping.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseEventlogResult:
        """Parse 'show license eventlog' output.

        Args:
            output: Raw CLI output from 'show license eventlog' command.

        Returns:
            Parsed event log data.

        Raises:
            ValueError: If no event log entries are found.
        """
        events: list[EventEntry] = []
        result = ShowLicenseEventlogResult(events=events)
        lines = (
            command_body(output, r"show license eventlog(?: 2)?").strip().splitlines()
        )
        _preamble(lines, result)
        # Logs without the load/clock preamble may contain free text and
        # truncated attribute continuations accepted by the original parser.
        strict = "load" in result or "time_source" in result
        current_attrs_text = ""
        current_event: EventEntry | None = None

        for line in lines:
            # Skip the header line.
            if _HEADER_RE.match(line):
                continue

            # Skip blank lines.
            if not line.strip():
                _finalize_event(
                    current_event, current_attrs_text, events, strict=strict
                )
                current_event = None
                current_attrs_text = ""
                continue

            # Try to match a new event start.
            match = _EVENT_START_RE.match(line)
            if match:
                # Finalize the previous event if one is pending.
                _finalize_event(
                    current_event, current_attrs_text, events, strict=strict
                )

                current_event = {
                    "timestamp": match.group("timestamp"),
                    "timezone": match.group("timezone"),
                    "event_type": match.group("event_type"),
                }
                current_attrs_text = match.group("attrs_start") or ""
            elif current_event is not None:
                # Continuation line: append to current attributes text.
                current_attrs_text += " " + line.strip()
            elif strict:
                raise ValueError(f"Invalid event: {line}")

        # Finalize the last event.
        _finalize_event(current_event, current_attrs_text, events, strict=strict)

        if not events:
            msg = "No event log entries found in output"
            raise ValueError(msg)

        return result


def _finalize_event(
    event: EventEntry | None,
    attrs_text: str,
    events: list[EventEntry],
    *,
    strict: bool,
) -> None:
    """Finalize a pending event by parsing its attributes and appending."""
    if event is None:
        return
    attrs_text = attrs_text.strip()
    if attrs_text:
        attrs = _log_attributes(attrs_text) if strict else _parse_attributes(attrs_text)
        if attrs:
            event["attributes"] = attrs
    events.append(event)
