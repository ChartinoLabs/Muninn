"""Parse IOS-XE Call Home settings and detailed profiles."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines
from muninn.parsers.iosxe.show_call_home import (
    PROFILE_STATUS,
    AlertGroup,
    AlertGroupName,
    CommonSettings,
    ProfileName,
    normalize_key,
    read_alert_groups,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_home_detail import (
        ShowCallHomeDetailResultWithNulls,
    )

Pattern = Annotated[str, SchemaDoc("Syslog subscription pattern.")]
Message = Annotated[str, SchemaDoc("Periodic information message type.")]


class Settings(CommonSettings, total=False):
    """Reported settings and profile states in the summary."""

    profiles: dict[ProfileName, str]
    rate_limit_messages_per_minute: int
    snapshot_command: str


class ProfileDetail(TypedDict, total=False):
    """Transport, scheduling, and severity subscriptions for a profile."""

    status: str
    mode: str
    reporting_data: list[str]
    preferred_message_format: str
    message_size_limit_bytes: int
    transport_method: str
    email_addresses: list[str]
    other_addresses: list[str]
    periodic_messages: dict[Message, str]
    alert_groups: dict[AlertGroupName, str]
    syslog_patterns: dict[Pattern, str]


class ShowCallHomeDetailResult(TypedDict, total=False):
    """Settings, available alert groups, and profile details."""

    settings: Settings
    alert_groups: dict[AlertGroupName, AlertGroup]
    profiles: dict[ProfileName, ProfileDetail]


def _setting(line: str, fields: dict[str, object]) -> None:
    label, sep, value = line.partition(":")
    key = normalize_key(label)
    value = value.strip()
    if (
        not sep
        or key not in Settings.__annotations__
        or key in {"profiles", "http_secure", "rate_limit_messages_per_minute"}
    ):
        raise ValueError(f"Invalid Call Home setting: {line}")
    if is_placeholder(value) or value == "Not yet set up":
        return
    if key == "source_interface":
        value = canonical_interface_name(value, os=OS.CISCO_IOSXE)
    add(fields, key, value, line)


def _settings(lines: Lines) -> Settings:
    fields: dict[str, object] = {}
    profiles: dict[str, str] = {}
    while lines.rows and lines.next_line not in {
        "Available alert groups:",
        "Profiles:",
    }:
        if row := lines.take(PROFILE_STATUS):
            add(profiles, row[1], row[2], row[0])
        elif lines.take("http secure:"):
            if value := lines.value(r"server identity check:\s*(.+)"):
                add(fields, "http_secure", {"server_identity_check": value}, value)
        elif rate := lines.take(
            r"Rate-limit:\s*(?:(\d+) message\(s\) per minute"
            rf"|{PLACEHOLDER}(?: message\(s\) per minute)?)"
        ):
            if rate[1]:
                add(fields, "rate_limit_messages_per_minute", int(rate[1]), rate[0])
        else:
            _setting(lines.rows.popleft(), fields)
    if profiles:
        fields["profiles"] = profiles
    return cast(Settings, fields)


def _severities(lines: Lines) -> dict[str, str]:
    lines.expect(r"-+\s+-+")
    result: dict[str, str] = {}
    while lines.rows and not lines.next_line.startswith(
        ("Syslog-Pattern ", "Profile Name:")
    ):
        row = lines.expect(r"(\S+)\s+(\S+)")
        add(result, row[1], row[2], row[0])
    return result


def _profile(lines: Lines) -> ProfileDetail:
    entry = ProfileDetail()
    if value := lines.value(r"Profile status:\s*(.+)"):
        entry["status"] = value
    if value := lines.value(r"Profile mode:\s*(.+)"):
        entry["mode"] = value
    if value := lines.value(r"Reporting Data:\s*(.+)"):
        entry["reporting_data"] = value.split(", ")
    if value := lines.value(r"Preferred Message Format:\s*(.+)"):
        entry["preferred_message_format"] = value
    if size := lines.take(
        rf"Message Size Limit:\s*(?:(\d+) Bytes|{PLACEHOLDER}(?: Bytes)?)"
    ):
        if size[1]:
            entry["message_size_limit_bytes"] = int(size[1])
    if value := lines.value(r"Transport Method:\s*(.+)"):
        entry["transport_method"] = value
    if value := lines.value(r"Email address\(es\):\s*(.+)"):
        entry["email_addresses"] = value.split(", ")
    if value := lines.value(r"Other address\(es\):\s*(.+)"):
        entry["other_addresses"] = value.split(", ")
    _subscriptions(lines, entry)
    return entry


def _subscriptions(lines: Lines, entry: ProfileDetail) -> None:
    while row := lines.take(r"Periodic (.+?) info message is scheduled (.+)"):
        add(entry.setdefault("periodic_messages", {}), row[1], row[2], row[0])
    if lines.take(r"Alert-group\s+Severity"):
        entry["alert_groups"] = _severities(lines)
    if lines.take(r"Syslog-Pattern\s+Severity"):
        entry["syslog_patterns"] = _severities(lines)


@register(OS.CISCO_IOSXE, "show call-home detail")
class ShowCallHomeDetailParser(
    BaseParser[ShowCallHomeDetailResult, "ShowCallHomeDetailResultWithNulls"]
):
    """Parse detailed Call Home output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCallHomeDetailResult:
        """Read summary settings and the subscriptions for each named profile."""
        lines = Lines(output, "show call-home detail")
        lines.expect("Current call home settings:")
        result = ShowCallHomeDetailResult(settings=_settings(lines))
        if lines.take("Available alert groups:"):
            result["alert_groups"] = read_alert_groups(lines)
        if lines.take("Profiles:"):
            result["profiles"] = {}
            while lines.rows:
                name = lines.expect(r"Profile Name:\s*(.+)")
                add(result["profiles"], name[1], _profile(lines), name[0])
        lines.finish()
        if not any(result.values()):
            raise ValueError("Missing Call Home details")
        return result
