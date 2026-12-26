"""Parse Cisco ASA ``show vpn-sessiondb``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_vpn_sessiondb import (
        ShowVpnSessiondbResultWithNulls,
    )


class Counts(TypedDict, total=False):
    """Active, cumulative, peak, and inactive columns."""

    active: int
    cumulative: int
    peak_concurrent: int
    inactive: int


class Category(Counts):
    """Session category and the protocols indented beneath it."""

    protocols: NotRequired[dict[Annotated[str, SchemaDoc("VPN protocol.")], Counts]]


class ShowVpnSessiondbResult(TypedDict):
    """Session and tunnel summaries, including the totals as printed."""

    sessions: dict[Annotated[str, SchemaDoc("VPN session category.")], Category]
    total_active_and_inactive: NotRequired[int]
    total_cumulative: NotRequired[int]
    device_total_vpn_capacity: NotRequired[int]
    device_load_pct: NotRequired[int]
    tunnels: NotRequired[dict[Annotated[str, SchemaDoc("Tunnel type.")], Counts]]
    tunnel_totals: NotRequired[Counts]


_TOTALS = (
    (
        rf"Total Active and Inactive\s*:\s*({NUMBER})\s+"
        rf"Total Cumulative\s*:\s*({NUMBER})",
        ("total_active_and_inactive", "total_cumulative"),
    ),
    (rf"Device Total VPN Capacity\s*:\s*({NUMBER})", ("device_total_vpn_capacity",)),
    (rf"Device Load\s*:\s*({NUMBER})%?", ("device_load_pct",)),
)
_HEADINGS = {
    "Active : Cumulative : Peak Concur : Inactive",
    "Active : Cumulative : Peak Concurrent",
}
_KEYS = ("active", "cumulative", "peak_concurrent", "inactive")


def _total(result: ShowVpnSessiondbResult, line: str) -> bool:
    for pattern, keys in _TOTALS:
        if m := re.fullmatch(pattern, line):
            for key, value in counters(keys, *m.groups()).items():
                add(cast(dict, result), key, value, line)
            return True
    return False


def _counts(line: str, *, tunnels: bool) -> tuple[str, dict[str, int]]:
    name, *values = map(str.strip, line.split(":"))
    lengths = {2} if tunnels and name == "Totals" else ({3} if tunnels else {3, 4})
    if (
        not name
        or len(values) not in lengths
        or any(v and not re.fullmatch(NUMBER, v) for v in values)
    ):
        raise ValueError(f"Invalid VPN counters: {line}")
    return name, counters(_KEYS[: len(values)], *values)


def _sessions(result: ShowVpnSessiondbResult, rows: list[str], indent: int) -> None:
    category = None
    for raw in rows:
        line = raw.strip()
        if _total(result, line):
            category = None
            continue
        name, values = _counts(line, tunnels=False)
        if len(raw) - len(line) > indent:
            if category is None:
                raise ValueError(f"Missing VPN category: {line}")
            add(category.setdefault("protocols", {}), name, cast(Counts, values), line)
        else:
            category = cast(Category, values)
            add(result["sessions"], name, category, line)
    if not result["sessions"]:
        raise ValueError("Missing VPN session rows")


def _tunnels(result: ShowVpnSessiondbResult, rows: list[str]) -> None:
    tunnels: dict[str, Counts] = {}
    for line in rows:
        name, values = _counts(line, tunnels=True)
        if name == "Totals":
            add(cast(dict, result), "tunnel_totals", values, line)
        else:
            add(tunnels, name, cast(Counts, values), line)
    if not tunnels:
        raise ValueError("Missing tunnel rows")
    result["tunnels"] = tunnels


@register(
    OS.CISCO_ASA,
    r"show vpn-sessiondb (?P<summary>summary)",
    doc_template="show vpn-sessiondb <summary>",
)
@register(OS.CISCO_ASA, "show vpn-sessiondb")
class ShowVpnSessiondbParser(
    BaseParser[ShowVpnSessiondbResult, "ShowVpnSessiondbResultWithNulls"]
):
    """Parser for Cisco ASA ``show vpn-sessiondb``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowVpnSessiondbResult:
        """Parse ``show vpn-sessiondb`` CLI output."""
        rows = [
            row
            for row in cli_lines(output, aligned=True)
            if not SEPARATOR_DASH_RE.fullmatch(row.strip())
            and " ".join(row.split()) not in _HEADINGS
        ]
        if not rows or rows[0].strip() != "VPN Session Summary":
            raise ValueError(f"Missing VPN session heading: {rows[:1]}")
        result = ShowVpnSessiondbResult(sessions={})
        end = next(
            (i for i, row in enumerate(rows) if row.strip() == "Tunnels Summary"),
            len(rows),
        )
        _sessions(result, rows[1:end], len(rows[0]) - len(rows[0].lstrip()))
        if end < len(rows):
            _tunnels(result, rows[end + 1 :])
        return result
