"""Parse IOS-XE 'show terminal' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import is_placeholder, system_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_terminal import ShowTerminalResultWithNulls


class SpecialChars(TypedDict):
    """Configured terminal control characters."""

    escape: NotRequired[str]
    hold: NotRequired[str]
    stop: NotRequired[str]
    start: NotRequired[str]
    disconnect: NotRequired[str]
    activation: NotRequired[str]


class Timeouts(TypedDict):
    """Timeouts in CLI notation, including 'never'."""

    idle_exec: NotRequired[str]
    idle_session: NotRequired[str]
    modem_answer: NotRequired[str]
    session: NotRequired[str]
    dispatch: NotRequired[str]
    idle_session_disconnect_warning: NotRequired[str]
    login_sequence_user_response: NotRequired[str]
    autoselect_initial_wait: NotRequired[str]


class ShowTerminalResult(TypedDict):
    """Terminal line, dimensions, communication settings, and session options."""

    line: int
    location: NotRequired[str]
    type: NotRequired[str]
    length_lines: NotRequired[int]
    width_columns: NotRequired[int]
    baud_rate_tx: NotRequired[int]
    baud_rate_rx: NotRequired[int]
    parity: NotRequired[str]
    stopbits: NotRequired[int]
    databits: NotRequired[int]
    status: NotRequired[list[str]]
    capabilities: NotRequired[list[str]]
    modem_state: NotRequired[str]
    special_chars: NotRequired[SpecialChars]
    timeouts: NotRequired[Timeouts]
    modem_type: NotRequired[str]
    session_limit: NotRequired[int]
    time_since_activation: NotRequired[str]
    editing: NotRequired[str]
    history: NotRequired[str]
    history_size: NotRequired[int]
    dns_resolution_in_show_commands: NotRequired[str]
    full_user_help: NotRequired[str]
    allowed_input_transports: NotRequired[list[str]]
    allowed_output_transports: NotRequired[list[str]]
    preferred_transport: NotRequired[str]
    shell: NotRequired[str]
    shell_trace: NotRequired[str]
    output_characters_padded: NotRequired[bool]
    special_data_dispatching_characters: NotRequired[bool]


_COUNT = r"(?:\d+|(?i:N/A|none|unknown|not set|--?))"
_SETTINGS = (
    re.compile(
        r'Line (?P<line>\d+), Location: "(?P<location>[^"]*)", Type: "(?P<type>[^"]*)"'
    ),
    re.compile(
        rf"Length: (?P<length_lines>{_COUNT}) lines, "
        rf"Width: (?P<width_columns>{_COUNT}) columns"
    ),
    re.compile(
        rf"Baud rate \(TX/RX\) is (?P<baud_rate_tx>{_COUNT})/(?P<baud_rate_rx>{_COUNT})"
        rf"(?:, (?P<parity>.+) parity, (?P<stopbits>{_COUNT}) stopbits, "
        rf"(?P<databits>{_COUNT}) databits)?"
    ),
    re.compile(r"Status: (?P<status>.+)"),
    re.compile(r"Capabilities: (?P<capabilities>.+)"),
    re.compile(r"Modem state: (?P<modem_state>.+)"),
    re.compile(r"Modem type is (?P<modem_type>.+)\."),
    re.compile(r"Session limit is (?P<session_limit>.+)\."),
    re.compile(r"Time since activation: (?P<time_since_activation>.+)"),
    re.compile(r"Editing is (?P<editing>.+)\."),
    re.compile(
        r"History is (?P<history>[^,]+)"
        rf"(?:, history size is (?P<history_size>{_COUNT}))?\."
    ),
    re.compile(
        r"DNS resolution in show commands is (?P<dns_resolution_in_show_commands>.+)"
    ),
    re.compile(r"Full user help is (?P<full_user_help>.+)"),
    re.compile(r"Allowed input transports are (?P<allowed_input_transports>.+)\."),
    re.compile(r"Allowed output transports are (?P<allowed_output_transports>.+)\."),
    re.compile(r"Preferred transport is (?P<preferred_transport>.+)\."),
    re.compile(r"Shell: (?P<shell>.+)"),
    re.compile(r"Shell trace: (?P<shell_trace>.+)"),
)
_COUNTS = {
    "line",
    "length_lines",
    "width_columns",
    "baud_rate_tx",
    "baud_rate_rx",
    "stopbits",
    "databits",
    "history_size",
    "session_limit",
}
_NEGATIVES = {
    "No output characters are padded": "output_characters_padded",
    "No special data dispatching characters": "special_data_dispatching_characters",
}
_TIMEOUTS = {
    "Idle Session Disconnect Warning": "idle_session_disconnect_warning",
    "Login-sequence User Response": "login_sequence_user_response",
    "Autoselect Initial Wait": "autoselect_initial_wait",
}
_COLUMNS = {
    "Special Chars:": (
        "special_chars",
        ["Escape", "Hold", "Stop", "Start", "Disconnect", "Activation"],
    ),
    "Timeouts:": (
        "timeouts",
        ["Idle EXEC", "Idle Session", "Modem Answer", "Session", "Dispatch"],
    ),
}


def _timeout(value: str, row: str) -> None:
    if not is_placeholder(value) and not re.fullmatch(r"never|\d+:\d+:\d+", value):
        raise ValueError(f"Invalid timeout: {row}")


def _columns(header: str, row: str, labels: list[str]) -> dict[str, str]:
    # The modem answer column can be blank between two populated cells.
    columns = list(re.compile(r"\S+(?: \S+)*").finditer(header, header.index(":") + 1))
    if (
        not row.strip()
        or [m[0] for m in columns] != labels
        or row[: columns[0].start()].strip()
    ):
        raise ValueError(f"Invalid terminal columns: {header} / {row}")
    starts = [m.start() for m in columns]
    values = {}
    for label, start, end in zip(labels, starts, [*starts[1:], len(row)], strict=True):
        value = row[start:end].strip()
        if header.strip().startswith("Timeouts:"):
            _timeout(value, row)
        if not is_placeholder(value):
            values[label.lower().replace(" ", "_")] = value
    return values


def _setting(line: str) -> dict:
    if line in _NEGATIVES:
        return {_NEGATIVES[line]: False}
    for pattern in _SETTINGS:
        if match := pattern.fullmatch(line):
            break
    else:
        raise ValueError(f"Unexpected terminal setting: {line}")
    return {
        key: _value(key, value, line)
        for key, value in match.groupdict().items()
        if value is not None and not is_placeholder(value)
    }


def _value(key: str, value: str, line: str) -> str | int | list[str]:
    if key in _COUNTS:
        if not value.isdecimal():
            raise ValueError(f"Invalid terminal count: {line}")
        return int(value)
    if key in {"status", "capabilities"}:
        return value.split(", ")
    if key.endswith("_transports"):
        return value.split()
    return value


def _add(result: dict, fields: dict, line: str) -> None:
    if result.keys() & fields.keys():
        raise ValueError(f"Repeated terminal setting: {line}")
    result.update(fields)


@register(OS.CISCO_IOSXE, "show terminal")
class ShowTerminalParser(BaseParser[ShowTerminalResult, "ShowTerminalResultWithNulls"]):
    """Parse 'show terminal' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowTerminalResult:
        """Read terminal settings and the two fixed-width tables."""
        result: dict = {}
        lines = iter(system_lines(output, cls.command, aligned=True))
        for raw in lines:
            line = raw.strip()
            if line.startswith(tuple(_COLUMNS)):
                key, labels = _COLUMNS[line.split(":")[0] + ":"]
                row = next(lines, "")
                fields = {key: _columns(raw, row, labels)}
            elif line in _TIMEOUTS:
                value = next(lines, "").strip()
                if not value or "timeouts" not in result:
                    raise ValueError(f"Missing timeout: {line}")
                _timeout(value, value)
                if not is_placeholder(value):
                    _add(result["timeouts"], {_TIMEOUTS[line]: value}, line)
                continue
            else:
                fields = _setting(line)
            _add(result, fields, line)
        if "line" not in result:
            raise ValueError("Missing terminal line")
        return cast(ShowTerminalResult, result)
