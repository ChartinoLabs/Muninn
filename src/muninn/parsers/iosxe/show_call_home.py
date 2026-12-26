"""Parser for 'show call-home' command on Cisco IOS and IOS-XE."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    Literal,
    NotRequired,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, system_lines
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_home import ShowCallHomeResultWithNulls

MailServerIndex = Annotated[str, SchemaDoc("Mail server index.")]
SnapshotIndex = Annotated[str, SchemaDoc("Snapshot command index.")]
AlertGroupName = Annotated[
    str,
    SchemaDoc("Alert group keyword in lowercase with words separated by underscores."),
]
ProfileName = Annotated[str, SchemaDoc("Call Home profile name.")]

_Section = Literal["settings", "alert_groups", "profiles"]


class HttpSecureSettings(TypedDict, total=False):
    """Schema for the nested ``http secure`` block."""

    server_identity_check: str


class MailServer(TypedDict):
    """Schema for one configured mail server."""

    address: str
    priority: int
    secure: NotRequired[str]


class CommonSettings(TypedDict, total=False):
    """Settings shared by the summary and detailed reports."""

    call_home_feature: str
    call_home_messages_from_address: str
    call_home_messages_reply_to_address: str
    vrf_for_call_home_messages: str
    contact_persons_email_address: str
    contact_persons_phone_number: str
    street_address: str
    customer_id: str
    contract_id: str
    site_id: str
    source_ip_address: str
    source_interface: str
    mail_server: str
    http_proxy: str
    http_secure: HttpSecureSettings
    http_resolve_hostname: str
    diagnostic_signature: str
    smart_licensing_messages: str
    aaa_authorization: str
    aaa_authorization_username: str
    data_privacy: str
    syslog_throttling: str


class CallHomeSettings(CommonSettings, total=False):
    """Schema for the flat settings block at the top of ``show call-home``."""

    rate_limit: str
    snapshot_command: str
    mail_servers: dict[MailServerIndex, MailServer]
    snapshot_commands: dict[SnapshotIndex, str]


class AlertGroup(TypedDict, total=False):
    """Schema for a single row in the alert-groups table."""

    state: str
    description: str


class Profile(TypedDict):
    """Schema for a single entry in the profiles map."""

    status: NotRequired[str]


class ShowCallHomeResult(TypedDict, total=False):
    """Schema for 'show call-home' parsed output."""

    settings: CallHomeSettings
    alert_groups: dict[AlertGroupName, AlertGroup]
    profiles: dict[ProfileName, Profile]


_SimpleSettingsKey = Literal[
    "call_home_feature",
    "call_home_messages_from_address",
    "call_home_messages_reply_to_address",
    "vrf_for_call_home_messages",
    "contact_persons_email_address",
    "contact_persons_phone_number",
    "street_address",
    "customer_id",
    "contract_id",
    "site_id",
    "source_ip_address",
    "source_interface",
    "mail_server",
    "http_proxy",
    "http_resolve_hostname",
    "diagnostic_signature",
    "smart_licensing_messages",
    "aaa_authorization",
    "aaa_authorization_username",
    "data_privacy",
    "syslog_throttling",
    "rate_limit",
    "snapshot_command",
]

_SIMPLE_SETTINGS_KEYS: frozenset[str] = frozenset(
    {
        "call_home_feature",
        "call_home_messages_from_address",
        "call_home_messages_reply_to_address",
        "vrf_for_call_home_messages",
        "contact_persons_email_address",
        "contact_persons_phone_number",
        "street_address",
        "customer_id",
        "contract_id",
        "site_id",
        "source_ip_address",
        "source_interface",
        "mail_server",
        "http_proxy",
        "http_resolve_hostname",
        "diagnostic_signature",
        "smart_licensing_messages",
        "aaa_authorization",
        "aaa_authorization_username",
        "data_privacy",
        "syslog_throttling",
        "rate_limit",
        "snapshot_command",
    }
)

_SECTION_HEADERS = {
    "Current call home settings:": "settings",
    "Available alert groups:": "alert_groups",
    "Profiles:": "profiles",
}

_ALERT_GROUP_PATTERN = re.compile(
    r"^\s*(?P<keyword>\S+)\s+(?P<state>Enable|Disable)\s+(?P<description>.+)$"
)
# Mail-server[1]: Address: 192.0.2.25 Priority: 1 Secure: none
_MAIL_SERVER_PATTERN = re.compile(
    r"^Mail-server\[(?P<index>\d+)\]:\s*Address:\s*(?P<address>\S+)\s+"
    r"Priority:\s*(?P<priority>\d+)\s+Secure:\s*(?P<secure>\S+)$"
)
# Snapshot command[0]: show clock
_SNAPSHOT_COMMAND_PATTERN = re.compile(
    r"^Snapshot command\[(?P<index>\d+)\]:\s*(?P<command>.+)$"
)
_PROFILE_STATUS_PATTERN = re.compile(
    r"^(?P<name>.+?)\s*\(status:\s*(?P<status>[^)]+)\)\s*$"
)


def normalize_key(value: str) -> str:
    """Lowercase, strip punctuation, collapse whitespace to underscores."""
    normalized = value.strip().lower()
    normalized = normalized.replace("'", "")
    normalized = normalized.replace("-", " ")
    return "_".join(normalized.split())


def _capture_profile_status(
    stripped: str,
    profile_statuses: dict[str, str],
) -> bool:
    """Record ``Profile: <name> (status: <state>)`` lines from settings block."""
    if not stripped.startswith("Profile:"):
        return False
    name_raw = stripped.split(":", 1)[1]
    match = _PROFILE_STATUS_PATTERN.match(name_raw.strip())
    if match is None:
        return True
    profile_statuses[match.group("name").strip()] = match.group("status").strip()
    return True


def _capture_indexed_setting(stripped: str, settings: CallHomeSettings) -> bool:
    """Record a numbered mail server or snapshot command."""
    if match := _MAIL_SERVER_PATTERN.match(stripped):
        server: MailServer = {
            "address": match.group("address"),
            "priority": int(match.group("priority")),
        }
        if match.group("secure") != "none":
            server["secure"] = match.group("secure")
        settings.setdefault("mail_servers", {})[match.group("index")] = server
        return True
    if match := _SNAPSHOT_COMMAND_PATTERN.match(stripped):
        commands = settings.setdefault("snapshot_commands", {})
        commands[match.group("index")] = match.group("command")
        return True
    return False


def _parse_settings_line(
    *,
    line: str,
    stripped: str,
    settings: CallHomeSettings,
    nested_setting: Literal["http_secure"] | None,
) -> Literal["http_secure"] | None:
    """Parse one line from the current settings block.

    Returns the nested-section state to carry into the next line. The
    ``http secure`` header introduces an indented sub-block whose
    ``server identity check`` entry nests under ``http_secure``.
    """
    if ":" not in stripped:
        return nested_setting
    key_text, value_text = (part.strip() for part in stripped.split(":", 1))
    normalized = normalize_key(key_text)
    indent = len(line) - len(line.lstrip())

    if indent > 4 and nested_setting == "http_secure":
        _apply_nested_http_secure(settings, normalized, value_text)
        return nested_setting
    return _apply_top_level_setting(settings, normalized, value_text)


def _apply_nested_http_secure(
    settings: CallHomeSettings,
    normalized: str,
    value: str,
) -> None:
    """Apply an indented key under the ``http secure`` sub-block."""
    if normalized != "server_identity_check":
        return
    http_secure = settings.get("http_secure") or HttpSecureSettings()
    http_secure["server_identity_check"] = value
    settings["http_secure"] = http_secure


def _apply_top_level_setting(
    settings: CallHomeSettings,
    normalized: str,
    value: str,
) -> Literal["http_secure"] | None:
    """Apply a top-level key from the settings block; return nested state."""
    if normalized == "http_secure":
        if value:
            return None
        settings["http_secure"] = HttpSecureSettings()
        return "http_secure"
    if normalized in _SIMPLE_SETTINGS_KEYS and value:
        settings[cast(_SimpleSettingsKey, normalized)] = value
    return None


def _maybe_record_profile(
    stripped: str,
    profiles: dict[str, Profile],
    profile_statuses: dict[str, str],
) -> None:
    """Record a profile entry from a ``Profile Name:`` line."""
    if not stripped.startswith("Profile Name:"):
        return
    name = stripped.split(":", 1)[1].strip()
    attrs: Profile = {}
    status = profile_statuses.get(name)
    if status is not None:
        attrs["status"] = status
    profiles[name] = attrs


PROFILE_STATUS = r"Profile:\s*(.+?)\s+\(status:\s*([^)]+)\)"


def read_profiles(lines: Lines) -> dict[str, str]:
    """Read profile status rows in Call Home transport settings."""
    profiles: dict[str, str] = {}
    while row := lines.take(PROFILE_STATUS):
        add(profiles, row[1], row[2], row[0])
    return profiles


def read_alert_groups(lines: Lines) -> dict[str, AlertGroup]:
    """Read the standalone or detailed table, keeping blank cells in place."""
    header = lines.expect(r"Keyword\s+State\s+Description")[0]
    lines.expect(r"-+\s+-+\s+-+")
    groups: dict[str, AlertGroup] = {}
    while lines.rows and lines.next_line != "Profiles:":
        line = lines.rows.popleft()
        row = re.fullmatch(rf"(\S+)\s+({CELL})(?:\s+(.+))?", line)
        if not row or row.start(2) < header.index("State"):
            raise ValueError(f"Invalid alert group: {line}")
        entry = AlertGroup()
        shift = max(0, len(row[1]) + 1 - header.index("State"))
        if row.start(2) >= header.index("Description") + shift:
            description = line[row.start(2) :]
        else:
            if has_value(row[2]):
                entry["state"] = row[2].lower()
            description = row[3]
        if description and has_value(description):
            entry["description"] = description
        add(groups, normalize_key(row[1]), entry, line)
    if not groups:
        raise ValueError("Missing alert groups")
    return groups


@register(OS.CISCO_IOSXE, "show call-home alert-group")
@register(OS.CISCO_IOS, "show call-home")
@register(OS.CISCO_IOSXE, "show call-home")
class ShowCallHomeParser(BaseParser[ShowCallHomeResult, "ShowCallHomeResultWithNulls"]):
    """Parser for ``show call-home`` output.

    Parses three sections: current settings (flat key-value pairs with an
    optional nested ``http secure`` block), the alert-groups table, and
    the list of configured profiles.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCallHomeResult:
        """Parse raw ``show call-home`` output into structured data."""
        lines = Lines("\n".join(system_lines(output, "show call-home alert-group")))
        if (
            lines.next_line == "Available alert groups:"
            and "Profiles:" not in lines.rows
        ):
            lines.rows.popleft()
            groups = read_alert_groups(lines)
            lines.finish()
            return {"alert_groups": groups}

        result: ShowCallHomeResult = {}

        # Profile status lives in the settings block as lines like
        # ``Profile: CiscoTAC-1 (status: INACTIVE)``. The Profiles section
        # then lists configured profiles by name. Statuses are tracked
        # separately and merged as each profile is enumerated.
        profile_statuses: dict[str, str] = {}
        section: _Section | None = None
        nested_setting: Literal["http_secure"] | None = None

        for raw_line in output.splitlines():
            line = raw_line.rstrip()
            stripped = line.strip()

            if not stripped or stripped.startswith("<"):
                continue

            new_section = _SECTION_HEADERS.get(stripped)
            if new_section is not None:
                section = cast(_Section, new_section)
                result.setdefault(section, {})
                nested_setting = None
                continue

            nested_setting = cls._dispatch_line(
                section=section,
                line=line,
                stripped=stripped,
                result=result,
                profile_statuses=profile_statuses,
                nested_setting=nested_setting,
            )

        return result

    @classmethod
    def _dispatch_line(
        cls,
        *,
        section: _Section | None,
        line: str,
        stripped: str,
        result: ShowCallHomeResult,
        profile_statuses: dict[str, str],
        nested_setting: Literal["http_secure"] | None,
    ) -> Literal["http_secure"] | None:
        """Route a non-header line to the handler for the current section."""
        if section == "settings":
            if _capture_profile_status(stripped, profile_statuses):
                return nested_setting
            if _capture_indexed_setting(stripped, result["settings"]):
                return None
            return _parse_settings_line(
                line=line,
                stripped=stripped,
                settings=result["settings"],
                nested_setting=nested_setting,
            )
        if section == "alert_groups":
            cls._parse_alert_group_line(line=line, alert_groups=result["alert_groups"])
            return None
        if section == "profiles":
            _maybe_record_profile(stripped, result["profiles"], profile_statuses)
        return None

    @classmethod
    def _parse_alert_group_line(
        cls,
        *,
        line: str,
        alert_groups: dict[str, AlertGroup],
    ) -> None:
        stripped = line.strip()
        if stripped.startswith("Keyword") or set(stripped) == {"-"}:
            return

        match = _ALERT_GROUP_PATTERN.match(line)
        if match is None:
            return

        keyword = normalize_key(match.group("keyword"))
        state = match.group("state").lower()
        alert_groups[keyword] = {
            "state": state,
            "description": match.group("description").strip(),
        }
