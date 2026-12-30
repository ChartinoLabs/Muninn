"""Parser for 'show line' command on Cisco IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset, output_lines
from muninn.parsers.iosxe._fields import add, sparse_row
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_line import ShowLineResultWithNulls

# IOS emits ``Tty Typ ...`` while IOS-XE inserts an extra ``Line`` column
# between ``Tty`` and ``Typ``. A single regex accepts both forms.
_HEADER_RE = re.compile(
    r"^\s*Tty(?P<line>\s+Line)?\s+Typ\s+Tx/Rx\s+A\s+Modem\s+Roty\s+AccO\s+AccI\s+"
    r"Uses\s+Noise\s+Overruns(?P<int>\s+Int)?\s*$"
)

# IOS-XE appends a trailing block listing lines that are not represented in
# the main table (e.g. ``Line(s) not in async mode -or- with no hardware
# support:`` followed by comma-separated ranges like ``2-865,900-905``).
_INACTIVE_HEADER_RE = re.compile(
    r"^\s*Line\(s\)\s+not\s+in\s+async\s+mode\s+-or-\s+with\s+no\s+hardware"
    r"\s+support\s*:\s*$"
)


# Row layout (columns are space-padded and some fields can be ``-``):
#   [*] <tty> [<line>] <typ> [<tx/rx>] <a> <modem> <roty> <acco> <acci>
#       <uses> <noise> <hw>/<sw> <int>
# The optional ``<line>`` column is IOS-XE-only; IOS omits it entirely.
# Anchoring ``<typ>`` to uppercase letters avoids the optional ``<line>``
# branch swallowing the type token on IOS rows like ``1 VTY ...``.
# The Tx/Rx column may be blank (no token at all) when the line type does
# not have a configured speed (CTY, VTY, etc.). When present, it appears as
# ``<tx>/<rx>``.
def _row_pattern(*, compact: bool) -> re.Pattern[str]:
    counter = NUMBER if compact else r"\d+"
    kind = r"\S+" if compact else "[A-Z]+"
    speed = rf"\d+/\d+|{MISSING}" if compact else r"\d+/\d+"
    interface = "" if compact else r"\s+(?P<interface>\S+)"
    overruns = rf"(?P<hw_overruns>{counter})/(?P<sw_overruns>{counter})"
    if compact:
        overruns = rf"(?:{overruns}|{MISSING})"
    return re.compile(
        r"^(?P<active>\*)?\s*"
        r"(?P<tty>\d+)\s+"
        r"(?:(?P<line>\d+)\s+)?"
        rf"(?P<typ>{kind})\s+"
        rf"(?:(?P<tx_rx>{speed})\s+)?"
        r"(?P<autobaud>\S+)\s+"
        r"(?P<modem>\S+)\s+"
        r"(?P<roty>\S+)\s+"
        r"(?P<acco>\S+)\s+"
        r"(?P<acci>\S+)\s+"
        rf"(?P<uses>{counter})\s+(?P<noise>{counter})\s+"
        rf"{overruns}{interface}\s*$"
    )


_ROW_RE = _row_pattern(compact=False)
_COMPACT_ROW = _row_pattern(compact=True)

_RANGE_RE = re.compile(r"^\s*(?P<start>\d+)(?:\s*-\s*(?P<end>\d+))?\s*$")

_PLACEHOLDER = "-"


def _omit_placeholder(value: str) -> str | None:
    """Return ``value`` unchanged, or ``None`` if it is the ``-`` placeholder."""
    return None if value == _PLACEHOLDER else value


TtyNumber = Annotated[str, SchemaDoc("TTY number.")]
RangeStart = Annotated[str, SchemaDoc("First line number in the inactive range.")]


class LineEntry(TypedDict):
    """Schema for a single line entry from 'show line'."""

    tty: int
    type: str
    active: bool
    uses: NotRequired[int]
    noise: NotRequired[int]
    hardware_overruns: NotRequired[int]
    software_overruns: NotRequired[int]
    # IOS-XE only: a separate Line index column in addition to Tty.
    line: NotRequired[
        Annotated[
            int, SchemaDoc("Line number from the separate Line column on IOS-XE.")
        ]
    ]
    tx_speed: NotRequired[int]
    rx_speed: NotRequired[int]
    autobaud: NotRequired[str]
    modem: NotRequired[str]
    rotary: NotRequired[str]
    access_class_out: NotRequired[str]
    access_class_in: NotRequired[str]
    interface: NotRequired[str]


class InactiveLineRange(TypedDict):
    """Schema for a contiguous range of lines not in async mode (IOS-XE)."""

    start: int
    end: int


class ShowLineResult(TypedDict):
    """Schema for 'show line' parsed output."""

    lines: dict[TtyNumber, LineEntry]
    # IOS-XE only: the trailing ``Line(s) not in async mode ...`` block
    # captured as a dict of ranges keyed by the starting line number.
    inactive_line_ranges: NotRequired[dict[RangeStart, InactiveLineRange]]


def _counters(match: re.Match[str], entry: LineEntry) -> None:
    if match["uses"].isdecimal():
        entry["uses"] = int(match["uses"])
    if match["noise"].isdecimal():
        entry["noise"] = int(match["noise"])
    if match["hw_overruns"] and match["hw_overruns"].isdecimal():
        entry["hardware_overruns"] = int(match["hw_overruns"])
    if match["sw_overruns"] and match["sw_overruns"].isdecimal():
        entry["software_overruns"] = int(match["sw_overruns"])


def _build_entry(
    match: re.Match[str], *, compact: bool = False
) -> tuple[str, LineEntry]:
    """Assemble a (tty, entry) tuple from a row match."""
    tty = match.group("tty")
    entry: LineEntry = {
        "tty": int(tty),
        "type": match.group("typ"),
        "active": match.group("active") == "*",
    }
    _counters(match, entry)

    # IOS-XE-only ``Line`` column; absent on IOS output.
    line_value = match.group("line")
    if line_value is not None:
        entry["line"] = int(line_value)

    tx_rx = match.group("tx_rx")
    if tx_rx and not is_unset(tx_rx):
        tx_speed, rx_speed = tx_rx.split("/", 1)
        entry["tx_speed"] = int(tx_speed)
        entry["rx_speed"] = int(rx_speed)

    if (autobaud := _omit_placeholder(match.group("autobaud"))) is not None:
        entry["autobaud"] = autobaud
    if (modem := _omit_placeholder(match.group("modem"))) is not None:
        entry["modem"] = modem
    if (rotary := _omit_placeholder(match.group("roty"))) is not None:
        entry["rotary"] = rotary
    if (acco := _omit_placeholder(match.group("acco"))) is not None:
        entry["access_class_out"] = acco
    if (acci := _omit_placeholder(match.group("acci"))) is not None:
        entry["access_class_in"] = acci
    if not compact and (interface := _omit_placeholder(match["interface"])):
        # IOS and IOS-XE share the same interface naming rules in
        # ``canonical_interface_name``, so a single OS arg suffices.
        entry["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOS)

    return tty, entry


def _terminal_lines(output: str) -> dict[str, LineEntry]:
    """Parse the terminal server table only when no released row matched."""
    rows = output_lines(output, "line")
    header = _HEADER_RE.fullmatch(rows[0]) if rows else None
    if not header or header["int"] or header["line"]:
        return {}
    lines: dict[str, LineEntry] = {}
    for row in rows[1:]:
        # Gaps around the centered Tx/Rx field and right-aligned counters.
        padded = sparse_row(row, (9, 22, 24, 30, 36, 41, 46, 53, 62))
        match = _COMPACT_ROW.fullmatch(padded)
        if not match or match["line"]:
            raise ValueError(f"Invalid terminal line: {row}")
        tty, entry = _build_entry(match, compact=True)
        for key in (
            "autobaud",
            "modem",
            "rotary",
            "access_class_out",
            "access_class_in",
        ):
            if is_unset(entry.get(key, "")):
                entry.pop(key, None)
        add(lines, tty, entry, row)
    return lines


def _parse_inactive_ranges(
    text: str, accumulator: dict[str, InactiveLineRange]
) -> None:
    """Parse comma-separated range tokens (e.g. '2-865,900-905') into ranges.

    A single line number ``N`` is normalised to ``{"start": N, "end": N}``.
    Each range is added to ``accumulator`` keyed by the string form of its
    starting line number.
    """
    for raw_token in text.split(","):
        token = raw_token.strip()
        if not token:
            continue
        match = _RANGE_RE.match(token)
        if match is None:
            continue
        start = int(match.group("start"))
        end_text = match.group("end")
        end = int(end_text) if end_text is not None else start
        if end < start:
            continue
        accumulator[str(start)] = {"start": start, "end": end}


@register(OS.CISCO_IOSXE, "show line")
@register(OS.CISCO_IOS, "show line")
class ShowLineParser(BaseParser[ShowLineResult, "ShowLineResultWithNulls"]):
    """Parser for 'show line' on Cisco IOS and IOS-XE.

    Parses the terminal line summary table showing TTY number, line type,
    Tx/Rx speed, modem/rotary/access-class settings, usage counters, and
    associated interface for each terminal line (CTY, VTY, AUX, TTY, ...).

    The ``*`` prefix in the leftmost column indicates an active session on
    that line and is exposed as ``active`` on the entry.

    On IOS-XE the table may include an additional ``Line`` column between
    ``Tty`` and ``Typ`` (exposed as the optional ``line`` field), and the
    output may be followed by a ``Line(s) not in async mode -or- with no
    hardware support`` block enumerating line numbers that are not
    represented in the table. When present, those ranges are returned as
    ``inactive_line_ranges`` — a dict keyed by the starting line number
    (as a string) with ``start``/``end`` pairs inclusive on both ends.
    Single numbers use ``start == end``. The ``inactive_line_ranges`` key
    is omitted for IOS output, which has no such trailing block.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLineResult:
        """Parse 'show line' output.

        Args:
            output: Raw CLI output from 'show line'.

        Returns:
            Line entries keyed by TTY number (as a string). On IOS-XE the
            result also includes ``inactive_line_ranges`` describing line
            numbers reported as not in async mode.

        Raises:
            ValueError: If no line entries are found in the output.
        """
        lines: dict[str, LineEntry] = {}
        inactive_line_ranges: dict[str, InactiveLineRange] = {}
        in_inactive_section = False
        saw_inactive_section = False

        for raw_line in output.splitlines():
            stripped = raw_line.strip()

            if not stripped:
                continue

            if (header := _HEADER_RE.match(raw_line)) and header["int"]:
                in_inactive_section = False
                continue

            if _INACTIVE_HEADER_RE.match(raw_line):
                in_inactive_section = True
                saw_inactive_section = True
                continue

            if in_inactive_section:
                _parse_inactive_ranges(stripped, inactive_line_ranges)
                continue

            match = _ROW_RE.match(raw_line)
            if match is None:
                continue

            tty, entry = _build_entry(match)
            lines[tty] = entry

        if not lines:
            lines = _terminal_lines(output)
        if not lines:
            msg = "No line entries found in 'show line' output"
            raise ValueError(msg)

        result: ShowLineResult = {"lines": lines}
        # Only emit ``inactive_line_ranges`` for IOS-XE output that actually
        # contained the trailing block; IOS output never has it.
        if saw_inactive_section:
            result["inactive_line_ranges"] = inactive_line_ranges
        return result
