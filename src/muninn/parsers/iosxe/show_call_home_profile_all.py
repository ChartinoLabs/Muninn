"""Parse IOS-XE 'show call-home profile all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, is_placeholder, named_blocks, read_fields
from ._security import Lines
from .show_call_home import ProfileName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_home_profile_all import ProfileResultWithNulls

MessageType = Annotated[str, SchemaDoc("Periodic information message type.")]
GroupName = Annotated[str, SchemaDoc("Alert group name as printed.")]
SyslogPattern = Annotated[str, SchemaDoc("Syslog matching expression.")]


class Schedule(TypedDict):
    """Recurrence and scheduled time for a periodic message."""

    frequency: str
    time: str


class Severity(TypedDict, total=False):
    """Severity reported for a subscribed group or pattern."""

    severity: str


class Profile(TypedDict, total=False):
    """Reporting, delivery, and severity settings for one profile."""

    status: str
    mode: str
    reporting_data: list[str]
    preferred_message_format: str
    message_size_limit_bytes: int
    transport_method: str
    http_address: str
    email_addresses: list[str]
    other_addresses: list[str]
    periodic_messages: dict[MessageType, Schedule]
    alert_groups: dict[GroupName, Severity]
    syslog_patterns: dict[SyslogPattern, Severity]


class ProfileResult(TypedDict):
    """Call Home profiles keyed by name."""

    profiles: dict[ProfileName, Profile]


_LABELS = {
    "Profile status": "status",
    "Profile mode": "mode",
    "Reporting Data": "reporting_data",
    "Preferred Message Format": "preferred_message_format",
    "Message Size Limit": "message_size_limit_bytes",
    "Transport Method": "transport_method",
    "HTTP address": "http_address",
    "Email address(es)": "email_addresses",
    "Other address(es)": "other_addresses",
}


def _settings(lines: Lines) -> Profile:
    rows: list[str] = []
    while row := lines.take(r"(?!Periodic )[^:]+:.*"):
        rows.append(row[0])
        if row[0].startswith("Email address(es):"):
            while email := lines.take(r"[^@\s]+@[^@\s]+"):
                rows[-1] += ", " + email[0]
    fields: dict[str, object] = dict(
        read_fields(
            rows,
            _LABELS,
            {"message_size_limit_bytes"},
            strict=True,
            units={"message_size_limit_bytes": "Bytes"},
        )
    )
    for key in ("email_addresses", "other_addresses", "reporting_data"):
        if key in fields:
            value = str(fields.pop(key))
            if value != "Not yet set up":
                fields[key] = [item.strip() for item in value.split(",")]
    return cast(Profile, fields)


def _severity_row(lines: Lines, width: int) -> tuple[str, str]:
    # A long pattern can fill its column and wrap the severity.
    if len(lines.next_line) >= width and " " not in lines.next_line:
        name = lines.rows.popleft()
        return name, lines.expect(CELL)[0]
    row = lines.expect(rf"(\S+)\s+({CELL})")
    if row.start(2) < width:
        raise ValueError(f"Misaligned severity row: {row[0]}")
    return row[1], row[2]


def _severities(lines: Lines) -> dict[str, Severity]:
    divider = lines.expect(r"(-+)\s+-+")
    severities: dict[str, Severity] = {}
    while lines.rows and not re.fullmatch(
        r"Syslog-Pattern\s+Severity", lines.next_line
    ):
        name, severity = _severity_row(lines, len(divider[1]))
        if is_placeholder(name) and is_placeholder(severity):
            continue
        if is_placeholder(name):
            raise ValueError(f"Incomplete severity row: {name} {severity}")
        entry: Severity = {}
        if not is_placeholder(severity):
            entry["severity"] = severity
        add(severities, name, entry, name)
    return severities


def _profile(body: list[str]) -> Profile:
    lines = Lines("\n".join(body))
    result = _settings(lines)
    while row := lines.take(
        r"Periodic (\S+) info message is scheduled (.+) at (\d+:\d+)"
    ):
        schedule: Schedule = {"frequency": row[2], "time": row[3]}
        add(result.setdefault("periodic_messages", {}), row[1], schedule, row[0])
    if lines.take(r"Alert-group\s+Severity"):
        result["alert_groups"] = _severities(lines)
    if lines.take(r"Syslog-Pattern\s+Severity"):
        result["syslog_patterns"] = _severities(lines)
    lines.finish()
    if not result:
        raise ValueError("Missing profile details")
    return result


@register(OS.CISCO_IOSXE, "show call-home profile all")
class ShowCallHomeProfileAllParser(BaseParser[ProfileResult, "ProfileResultWithNulls"]):
    """Parse Call Home delivery profiles and severity tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ProfileResult:
        """Read each profile with its own schedules and severity tables."""
        profiles = named_blocks(cli_lines(output), re.compile(r"Profile Name:\s+(.+)"))
        return {"profiles": {name: _profile(body) for name, body in profiles.items()}}
