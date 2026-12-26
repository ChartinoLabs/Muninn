"""Parse IOS-XE QFP SD-WAN FEC session summaries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import (
    NUMBER,
    PLACEHOLDER,
    Lines,
    has_value,
    table_fields,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_sdwan_datapath_fec_session_summary import (  # noqa: E501
        ShowQfpSdwanFecSessionSummaryResultWithNulls,
    )


TunnelIndex = Annotated[str, SchemaDoc("FEC tunnel index.")]
WindowNumber = Annotated[str, SchemaDoc("Open FEC window number.")]


class Window(TypedDict, total=False):
    """An open transmit or receive window."""

    flags: str
    cnt: int
    isn: int
    tos: int
    parity_len: int
    fec_len: int
    fec_data: str


class Session(TypedDict, total=False):
    """FEC session counters and open windows."""

    flags: str
    tx_data: int
    tx_parity: int
    rx_data: int
    rx_parity: int
    reconstruct: int
    windows: dict[WindowNumber, Window]


class ShowQfpSdwanFecSessionSummaryResult(TypedDict):
    """SD-WAN FEC sessions by tunnel index."""

    sessions: dict[TunnelIndex, Session]


_HEX = rf"(0[xX][0-9a-fA-F]+|{PLACEHOLDER})"
_SESSION = rf"(\d+)\s+{_HEX}" + 5 * rf"\s+{NUMBER}"
_WINDOW = _SESSION + rf"\s+{_HEX}"


def _columns(row: re.Match[str], names: tuple[str, ...]) -> dict[str, str | int]:
    values: dict[str, str | int] = {}
    if has_value(row[2]):
        values["flags"] = row[2]
    for key, value in zip(names, row.groups()[2:7], strict=True):
        if value:
            values[key] = int(value)
    return values


def _row(lines: Lines, header: str, pattern: str) -> re.Match[str]:
    if match := lines.take(pattern):
        return match
    line = lines.rows.popleft()
    cells = table_fields(line, header)
    # Keep rejecting truncated windows without a final pointer.
    if cells[0] and (cells[-1] or (pattern == _SESSION and any(cells[1:]))):
        aligned = " ".join(cell or "-" for cell in cells)
        if match := re.fullmatch(pattern.removeprefix(r"\s+"), aligned):
            return match
    raise ValueError(f"Invalid FEC row: {line}")


def _windows(lines: Lines) -> dict[str, Window]:
    header = lines.expect(
        r"\s+WinNo\s+Flags\s+Cnt\s+ISN\s+TOS\s+ParityLen\s+FecLen\s+FecData"
    )
    lines.expect(r"\s+-+")
    windows: dict[str, Window] = {}
    # A truncated window has the same column count as a session.
    while lines.next_line.startswith(" "):
        row = _row(lines, header[0], r"\s+" + _WINDOW)
        values = _columns(row, ("cnt", "isn", "tos", "parity_len", "fec_len"))
        if has_value(row[8]):
            values["fec_data"] = row[8]
        add(windows, row[1], cast(Window, values), row[0])
    if not windows:
        raise ValueError(f"Missing FEC window: {lines.next_line}")
    return windows


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature sdwan datapath fec session summary",
)
class ShowQfpSdwanFecSessionSummaryParser(
    BaseParser[
        ShowQfpSdwanFecSessionSummaryResult,
        "ShowQfpSdwanFecSessionSummaryResultWithNulls",
    ]
):
    """Parse QFP SD-WAN FEC session summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpSdwanFecSessionSummaryResult:
        """Attach each open window table to its preceding session."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        header = lines.expect(
            r"TUN_IDX\s+Flags\s+Tx_data\s+Tx_parity\s+Rx_data\s+Rx_parity\s+ReConstruct"
        )
        lines.expect("-+")
        sessions: dict[str, Session] = {}
        keys = ("tx_data", "tx_parity", "rx_data", "rx_parity", "reconstruct")
        while lines.rows:
            row = _row(lines, header[0], _SESSION)
            session = cast(Session, _columns(row, keys))
            if lines.take(r"\s+TX Win and Rx Wins open\s*:"):
                session["windows"] = _windows(lines)
            add(sessions, row[1], session, row[0])
        if not sessions:
            raise ValueError("Missing FEC sessions")
        return {"sessions": sessions}
