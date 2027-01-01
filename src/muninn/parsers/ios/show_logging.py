"""Parser for 'show logging' command on IOS/IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value, report_rows
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_logging import ShowLoggingResultWithNulls


LoggingHost = Annotated[str, SchemaDoc("Syslog server address or hostname.")]
TlsProfileName = Annotated[str, SchemaDoc("Syslog TLS profile name.")]
DiscriminatorName = Annotated[str, SchemaDoc("Message discriminator name.")]
TerminalName = Annotated[str, SchemaDoc("Monitor logging terminal name.")]


class TlsProfileEntry(TypedDict, total=False):
    """Settings of a named syslog TLS profile."""

    ciphersuites: list[str]
    trustpoint: str
    tls_version: str


class MessageDiscriminator(TypedDict):
    """A message discriminator and its match expression."""

    type: str
    action: str
    pattern: str


class SyslogEntry(TypedDict):
    """Schema for syslog status."""

    enabled: bool
    messages_dropped: int
    messages_rate_limited: int
    flushes: int
    overruns: int
    xml_disabled: bool
    filtering_disabled: bool


class LoggingSectionEntry(TypedDict):
    """Schema for a logging section (console, monitor, buffer)."""

    enabled: NotRequired[bool]
    level: NotRequired[str]
    messages_logged: NotRequired[int]
    filtering_messages_logged: NotRequired[int]
    terminals: NotRequired[dict[TerminalName, int]]
    xml_disabled: NotRequired[bool]
    filtering_disabled: NotRequired[bool]


class ExceptionLoggingEntry(TypedDict):
    """Schema for exception logging."""

    size_bytes: int


class PersistentLoggingEntry(TypedDict):
    """Schema for persistent logging."""

    enabled: bool
    url: NotRequired[str]
    disk_space_bytes: NotRequired[int]
    file_size_bytes: NotRequired[int]
    batch_size_bytes: NotRequired[int]
    threshold_capacity: NotRequired[int]
    alert: NotRequired[bool]
    immediate: NotRequired[bool]
    protected: NotRequired[bool]
    notify: NotRequired[bool]


class TrapHostEntry(TypedDict):
    """Schema for a trap logging host."""

    protocol: str
    tls_profile: NotRequired[str]
    authentication_disabled: NotRequired[bool]
    encryption_disabled: NotRequired[bool]
    port: int
    audit_disabled: bool
    link_status: NotRequired[str]
    message_lines_logged: NotRequired[int]
    message_lines_rate_limited: NotRequired[int]
    message_lines_dropped_by_md: NotRequired[int]
    xml_disabled: NotRequired[bool]
    sequence_number_disabled: NotRequired[bool]
    filtering_disabled: NotRequired[bool]


class TrapLoggingEntry(TypedDict):
    """Schema for trap logging."""

    enabled: NotRequired[bool]
    level: NotRequired[str]
    message_lines_logged: NotRequired[int]
    hosts: NotRequired[dict[LoggingHost, TrapHostEntry]]
    vrfs: NotRequired[dict[VrfName, dict[LoggingHost, TrapHostEntry]]]


class SourceInterfaceEntry(TypedDict):
    """Schema for a source interface entry."""

    interface: str
    vrf: NotRequired[str]


class LogMessageEntry(TypedDict):
    """Schema for a parsed log message."""

    sequence_number: NotRequired[int]
    timestamp: str
    timezone: NotRequired[str]
    facility: NotRequired[str]
    severity: NotRequired[int]
    mnemonic: NotRequired[str]
    message: str


class ShowLoggingResult(TypedDict):
    """Schema for 'show logging' parsed output."""

    syslog: NotRequired[SyslogEntry]
    active_message_discriminators: NotRequired[
        dict[DiscriminatorName, MessageDiscriminator]
    ]
    inactive_message_discriminators: NotRequired[
        dict[DiscriminatorName, MessageDiscriminator]
    ]
    active_filter_modules: NotRequired[list[str]]
    esm_messages_dropped: NotRequired[int]
    console_logging: NotRequired[LoggingSectionEntry]
    monitor_logging: NotRequired[LoggingSectionEntry]
    buffer_logging: NotRequired[LoggingSectionEntry]
    exception_logging: NotRequired[ExceptionLoggingEntry]
    exception_logging_enabled: NotRequired[bool]
    count_and_timestamp_logging: NotRequired[bool]
    file_logging: NotRequired[LoggingSectionEntry]
    persistent_logging: NotRequired[PersistentLoggingEntry]
    trap_logging: NotRequired[TrapLoggingEntry]
    source_interfaces: NotRequired[list[SourceInterfaceEntry]]
    tls_profiles: NotRequired[dict[TlsProfileName, TlsProfileEntry]]
    log_buffer_size_bytes: NotRequired[int]
    logs: NotRequired[list[LogMessageEntry]]


# --- Regex patterns ---

_SYSLOG_RE = re.compile(
    r"Syslog logging:\s*(enabled|disabled)\s*\("
    r"(\d+)\s*messages?\s*dropped,\s*"
    r"(\d+)\s*messages?\s*rate-limited,\s*"
    r"(\d+)\s*flushes?,\s*"
    r"(\d+)\s*overruns?,\s*"
    r"xml\s*(disabled|enabled),\s*"
    r"filtering\s*(disabled|enabled)\)"
)

_DISABLED_SECTION_RE = re.compile(
    r"(Console|Monitor|Buffer)\s+logging:\s*disabled"
    r"(?:,\s*xml\s+(disabled|enabled),?)?"
)
_SECTION_RE = re.compile(
    rf"(Console|Monitor|Buffer)\s+logging:\s*level\s+(\S+),\s*{NUMBER}\s*messages?\s*logged,\s*"
    r"xml\s*(disabled|enabled),?"
)
_FILTER = rf"filtering\s+(disabled|enabled)(?:\s+\({NUMBER}\s+messages?\s+logged\))?"
_EXCEPTION_RE = re.compile(
    r"(?:Exception Logging:|Logging Exception)\s*size\s*\((\d+)\s*bytes\)"
)
_COUNT_TS_RE = re.compile(r"Count and timestamp logging messages:\s*(disabled|enabled)")
_FILE_LOGGING_RE = re.compile(r"File logging:\s*(disabled|enabled)")

_PERSISTENT_RE = re.compile(
    r"^\s*Persistent logging:\s*(disabled|enabled)"
    r"(?:,\s*url\s+([^,\s]+))?"
    rf"(?:,\s*disk space\s+{NUMBER}\s*bytes)?"
    rf"(?:,\s*file size\s+{NUMBER}\s*bytes)?"
    rf"(?:,\s*batch size\s+{NUMBER}\s*bytes)?(?=,|$)"
)
_PERSISTENT_OPT = re.compile(rf"threshold capacity\s+{NUMBER}(?:\s+(alert))?")

_TRAP_RE = re.compile(
    rf"Trap logging:\s*level\s+(\S+),\s*{NUMBER}\s*message\s*lines?\s*logged"
)
_HOST_RE = re.compile(
    r"Logging to\s+(?P<host>\S+)\s+(?:\((?P<vrf>[^()\s]+)\)\s+)?"
    r"\((?P<protocol>[^()\s]+)\s+port\s+(?P<port>\d+),\s*audit\s+(?P<audit>disabled|enabled)"
    r"(?:,\s*(?:authentication (?P<auth>disabled|enabled),\s*"
    r"encryption (?P<encryption>disabled|enabled),\s*)?link\s+(?P<link>[^\s()]+))?\),?"
)
_SOURCE_INTF_HEADER_RE = re.compile(r"Logging Source-Interface:\s+VRF Name:")

_LOG_BUFFER_RE = re.compile(r"^Log Buffer\s*\((\d+)\s*bytes\):")

# Log message: optional seq number, timestamp, optional timezone, message body
_LOG_MSG_RE = re.compile(
    r"^(?:(\d+):\s+)?"  # optional sequence number
    r"(\*?[A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+(?:\.\d+)?)"  # timestamp
    r"(?:\s+([A-Z]{1,5}))?"  # optional timezone
    r":\s*(.*)"  # message body
)

_SYSLOG_MSG_RE = re.compile(r"^%([A-Z][A-Z0-9_]*)-(\d)-([A-Z0-9_]+):\s*(.*)")


def _parse_syslog_header(line: str, lines: Lines) -> SyslogEntry:
    """The header can wrap after the rate-limited count."""
    if line.endswith(",") and lines.rows:
        line += " " + lines.rows.popleft()
    m = _SYSLOG_RE.fullmatch(line)
    if not m:
        raise ValueError(f"Invalid syslog header: {line}")
    return {
        "enabled": m[1] == "enabled",
        "messages_dropped": int(m[2]),
        "messages_rate_limited": int(m[3]),
        "flushes": int(m[4]),
        "overruns": int(m[5]),
        "xml_disabled": m[6] == "disabled",
        "filtering_disabled": m[7] == "disabled",
    }


def _parse_section(line: str, lines: Lines) -> tuple[str, LoggingSectionEntry] | None:
    """Read the filtering and monitor details only for their own section."""
    entry: LoggingSectionEntry
    if m := _DISABLED_SECTION_RE.fullmatch(line):
        entry = {"enabled": False}
        if m[2]:
            entry["xml_disabled"] = m[2] == "disabled"
    elif m := _SECTION_RE.fullmatch(line):
        entry = {"level": m[2], "xml_disabled": m[4] == "disabled"}
        if m[3]:
            entry["messages_logged"] = int(m[3])
    else:
        return None
    if filt := lines.take(_FILTER):
        entry["filtering_disabled"] = filt[1] == "disabled"
        if filt[2]:
            entry["filtering_messages_logged"] = int(filt[2])
    if m[1] == "Monitor":
        while terminal := lines.take(r"Logging to:\s+([^\s()]+)\((\d+)\)"):
            add(
                entry.setdefault("terminals", {}),
                terminal[1],
                int(terminal[2]),
                terminal[0],
            )
    return m[1].lower() + "_logging", entry


def _apply_persistent_groups(m: re.Match[str], entry: PersistentLoggingEntry) -> None:
    """Apply regex groups from persistent logging match to entry."""
    if has_value(m[2]):
        entry["url"] = m[2]
    if val := m.group(3):
        entry["disk_space_bytes"] = int(val)
    if val := m.group(4):
        entry["file_size_bytes"] = int(val)
    if val := m.group(5):
        entry["batch_size_bytes"] = int(val)


def _parse_persistent(line: str, m: re.Match[str]) -> PersistentLoggingEntry:
    """Read comma-separated options following the persistent log sizes."""
    entry: PersistentLoggingEntry = {"enabled": m[1] == "enabled"}
    _apply_persistent_groups(m, entry)
    seen: set[str] = set()
    for option in line[m.end() :].split(",")[1:]:
        word = option.strip()
        name = word.split(" ", 1)[0]
        if name in seen:
            raise ValueError(f"Duplicate persistent logging option: {line}")
        seen.add(name)
        if threshold := _PERSISTENT_OPT.fullmatch(word):
            if threshold[1]:
                entry["threshold_capacity"] = int(threshold[1])
            if threshold[2]:
                entry["alert"] = True
        elif word in {"immediate", "protected", "notify"}:
            entry[word] = True
        else:
            raise ValueError(f"Invalid persistent logging option: {line}")
    return entry


def _host_details(lines: Lines, host: TrapHostEntry) -> None:
    """Consume only the current host's optional detail rows."""
    if (count := lines.number(rf"({CELL})\s+message\s+lines?\s+logged,?")) is not None:
        host["message_lines_logged"] = count
    if (
        count := lines.number(rf"({CELL})\s+message\s+lines?\s+rate-limited,?")
    ) is not None:
        host["message_lines_rate_limited"] = count
    if (
        count := lines.number(rf"({CELL})\s+message\s+lines?\s+dropped-by-MD,?")
    ) is not None:
        host["message_lines_dropped_by_md"] = count
    if xml := lines.take(
        r"xml\s+(disabled|enabled)(?:,\s*sequence number\s+(disabled|enabled))?"
    ):
        host["xml_disabled"] = xml[1] == "disabled"
        if xml[2]:
            host["sequence_number_disabled"] = xml[2] == "disabled"
    if filt := lines.take(r"filtering\s+(disabled|enabled)"):
        host["filtering_disabled"] = filt[1] == "disabled"
    if profile := lines.value(rf"tls-profile:\s*({CELL})"):
        host["tls_profile"] = profile


def _parse_trap(lines: Lines, m: re.Match[str]) -> TrapLoggingEntry:
    """Read complete host headers, including wrapped link status."""
    trap: TrapLoggingEntry = {"level": m[1]}
    if m[2]:
        trap["message_lines_logged"] = int(m[2])
    while lines.next_line.startswith("Logging to"):
        line = lines.rows.popleft()
        if line.endswith(",") and not line.endswith("),") and lines.rows:
            line += " " + lines.rows.popleft()
        row = _HOST_RE.fullmatch(line)
        if not row:
            raise ValueError(f"Invalid logging host: {line}")
        host = TrapHostEntry(
            protocol=row["protocol"],
            port=int(row["port"]),
            audit_disabled=row["audit"] == "disabled",
        )
        if has_value(row["vrf"]):
            hosts = trap.setdefault("vrfs", {}).setdefault(row["vrf"], {})
        else:
            hosts = trap.setdefault("hosts", {})
        if row["auth"]:
            host["authentication_disabled"] = row["auth"] == "disabled"
            host["encryption_disabled"] = row["encryption"] == "disabled"
        if has_value(row["link"]):
            host["link_status"] = row["link"]
        add(hosts, row["host"], host, line)
        _host_details(lines, host)
    return trap


def _parse_source_interfaces(lines: Lines) -> list[SourceInterfaceEntry]:
    """Keep repeated source interfaces in printed order."""
    interfaces: list[SourceInterfaceEntry] = []
    while row := lines.take(rf"({INTERFACE_NAME})(?:\s+({CELL}))?"):
        entry: SourceInterfaceEntry = {
            "interface": canonical_interface_name(row[1], os=OS.CISCO_IOS)
        }
        if has_value(row[2]):
            entry["vrf"] = row[2]
        interfaces.append(entry)
    return interfaces


def _parse_tls_profiles(lines: Lines) -> dict[str, TlsProfileEntry]:
    """Read each profile independently, including the explicit Default settings."""
    profiles: dict[str, TlsProfileEntry] = {}
    while row := lines.take(r"Profile Name:\s*(\S+)"):
        profile = TlsProfileEntry()
        add(profiles, row[1], profile, row[0])
        if suites := lines.value(r"Ciphersuites:\s*(.+)"):
            profile["ciphersuites"] = suites.split()
        if trustpoint := lines.value(rf"Trustpoint:\s*({CELL})"):
            profile["trustpoint"] = trustpoint
        if version := lines.value(rf"TLS version:\s*({CELL})"):
            profile["tls_version"] = version
    return profiles


def _parse_discriminators(lines: Lines) -> dict[str, MessageDiscriminator]:
    """Preserve spaces and quoting in the final column."""
    entries: dict[str, MessageDiscriminator] = {}
    while row := lines.take(r"(\S+)\s+([^\s:]+)\s+(\S+)\s{2,}(.+)"):
        entry = MessageDiscriminator(type=row[2], action=row[3], pattern=row[4])
        add(entries, row[1], entry, row[0])
    return entries


def _parse_log_message(line: str) -> LogMessageEntry | None:
    """Parse a single log message line."""
    m = _LOG_MSG_RE.match(line)
    if not m:
        return None
    entry: LogMessageEntry = {
        "timestamp": m.group(2),
        "message": m.group(4),
    }
    if m.group(1):
        entry["sequence_number"] = int(m.group(1))
    if m.group(3):
        entry["timezone"] = m.group(3)

    # Try to parse syslog facility/severity/mnemonic from message body
    syslog_m = _SYSLOG_MSG_RE.match(m.group(4))
    if syslog_m:
        entry["facility"] = syslog_m.group(1)
        entry["severity"] = int(syslog_m.group(2))
        entry["mnemonic"] = syslog_m.group(3)
        entry["message"] = (
            f"%{syslog_m.group(1)}-{syslog_m.group(2)}-{syslog_m.group(3)}: "
            f"{syslog_m.group(4)}"
        )
    return entry


def _config_value(line: str) -> tuple[str, object] | None:
    """Read single-line settings."""
    if m := _EXCEPTION_RE.fullmatch(line):
        return "exception_logging", {"size_bytes": int(m[1])}
    if line == "Exception Logging: Disabled":
        # The released exception_logging section requires a printed size.
        return "exception_logging_enabled", False
    if m := _COUNT_TS_RE.fullmatch(line):
        return "count_and_timestamp_logging", m[1] == "enabled"
    if m := _FILE_LOGGING_RE.fullmatch(line):
        return "file_logging", {"enabled": m[1] == "enabled"}
    if m := _PERSISTENT_RE.match(line):
        return "persistent_logging", _parse_persistent(line, m)
    if m := re.fullmatch(r"ESM: (\d+) messages? dropped", line):
        return "esm_messages_dropped", int(m[1])
    if line == "No Active Message Discriminator.":
        return "active_message_discriminators", {}
    if line == "No Inactive Message Discriminator.":
        return "inactive_message_discriminators", {}
    if line == "No active filter modules.":
        return "active_filter_modules", []
    return None


def _config_entry(line: str, lines: Lines) -> tuple[str, object]:
    """Each section consumes its own details before the next header."""
    if line.startswith("Syslog logging:"):
        return "syslog", _parse_syslog_header(line, lines)
    if item := _config_value(line) or _parse_section(line, lines):
        return item
    if line == "Inactive Message Discriminator:":
        return "inactive_message_discriminators", _parse_discriminators(lines)
    if re.fullmatch(r"Trap logging:\s*disabled", line):
        return "trap_logging", {"enabled": False}
    if m := _TRAP_RE.fullmatch(line):
        return "trap_logging", _parse_trap(lines, m)
    if _SOURCE_INTF_HEADER_RE.fullmatch(line):
        return "source_interfaces", _parse_source_interfaces(lines)
    if line == "TLS Profiles:":
        return "tls_profiles", _parse_tls_profiles(lines)
    raise ValueError(f"Invalid logging configuration: {line}")


# Keep only known labels and continuations before consuming ordered details.
# An unrelated line may even separate the two halves of a wrapped header.
_CONFIG_ROW = re.compile(
    r"(?:Syslog|Console|Monitor|Buffer|File|Persistent|Trap)\s+logging:|"
    r"Exception Logging:|Logging Exception size\b|Logging Source-Interface:|"
    r"Count and timestamp logging messages:|ESM:|Log Buffer\s*\(|"
    r"No (?:(?:Active|Inactive) Message Discriminator|active filter modules)\.$|"
    r"Inactive Message Discriminator:$|TLS Profiles:$|"
    r"Profile Name:|Ciphersuites:|Trustpoint:|TLS version:|tls-profile:|"
    r"Logging to(?::|\s+\S+(?:\s+\(|$))|(?:authentication .+,\s*)?link\s+\S+\),?$|"
    r"\S+\s+flushes?,|xml\s+[^\s:]+(?:,\s*sequence number .+)?$|"
    r"filtering\s+[^\s:]+(?:\s+\(.+\))?$|"
    rf"{CELL}\s+message\s+lines?\s+(?:logged|rate-limited|dropped-by-MD),?$"
)


def _config_rows(config: list[str]) -> Lines:
    """Keep column positions until wrapped source rows have been joined."""
    rows: list[str] = []
    vrf_column = None
    interface_width = 0
    discriminators = False
    for raw in config:
        line = raw.strip()
        if _SOURCE_INTF_HEADER_RE.fullmatch(line):
            vrf_column = raw.index("VRF Name:")
            interface_width = line.index("VRF Name:")
            discriminators = False
        elif _CONFIG_ROW.match(line):
            vrf_column = None
            discriminators = line == "Inactive Message Discriminator:"
        elif (
            vrf_column is not None
            and raw.index(line) == vrf_column
            and re.fullmatch(rf"(?!.*:$){CELL}", line)
        ):
            # A short interface with a blank VRF is already a complete row.
            if len(rows[-1]) < interface_width - 1 or not INTERFACE_NAME_RE.fullmatch(
                rows[-1]
            ):
                raise ValueError(f"Unexpected source VRF: {line}")
            rows[-1] += " " + line
            continue
        elif vrf_column is not None:
            if not INTERFACE_NAME_RE.fullmatch(line.split()[0]):
                continue
        elif not (
            discriminators
            and re.match(r"[^\s:]+\s+[^\s:]+(?:\s{2,}[^\s:]+$|\s+[^\s:]+\s{2,})", line)
        ):
            continue
        rows.append(line)
    return Lines.from_rows(rows)


def _parse_config_section(config: list[str]) -> dict[str, object]:
    """Read configuration sections and reject orphaned details."""
    lines = _config_rows(config)
    result: dict[str, object] = {}
    while lines.rows:
        line = lines.rows.popleft()
        key, value = _config_entry(line, lines)
        add(result, key, value, line)
    return result


def _parse_logs(lines: list[str]) -> list[LogMessageEntry]:
    """Parse log messages from the log buffer section."""
    logs: list[LogMessageEntry] = []
    for line in lines:
        if not line.strip():
            continue
        entry = _parse_log_message(line)
        if entry:
            logs.append(entry)
    return logs


def _split_sections(
    lines: list[str],
) -> tuple[list[str], list[str], int | None]:
    """Split output into config lines, log lines, and buffer size."""
    for i, line in enumerate(lines):
        m = _LOG_BUFFER_RE.fullmatch(line.strip())
        if m:
            return lines[:i], lines[i + 1 :], int(m.group(1))
    return lines, [], None


@register(OS.CISCO_IOS, "show logging")
@register(OS.CISCO_IOSXE, "show logging")
class ShowLoggingParser(BaseParser[ShowLoggingResult, "ShowLoggingResultWithNulls"]):
    """Parser for 'show logging' on IOS/IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.LOGGING,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoggingResult:
        """Parse 'show logging' output."""
        lines = list(report_rows(output, "show logging"))
        config_lines, log_lines, log_buffer_size = _split_sections(lines)
        config = _parse_config_section(config_lines)
        if log_buffer_size is not None:
            config["log_buffer_size_bytes"] = log_buffer_size
            config["logs"] = _parse_logs(log_lines)
        return cast(ShowLoggingResult, config)
