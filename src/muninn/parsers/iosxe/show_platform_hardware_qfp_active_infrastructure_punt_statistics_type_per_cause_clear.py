"""Parse IOS-XE QFP per-cause punt and inject statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value, table_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_infrastructure_punt_statistics_type_per_cause_clear import (  # noqa: E501
        ShowQfpPuntStatisticsPerCauseClearResultWithNulls,
    )


CounterId = Annotated[str, SchemaDoc("Counter ID with leading zeros.")]


class Cause(TypedDict, total=False):
    """Packet counts for a punt or inject cause."""

    cause_name: str
    packets_received: int
    packets_transmitted: int


class CauseStats(TypedDict):
    """Reported cause count and per-counter statistics."""

    number_of_causes: NotRequired[int]
    counters: dict[CounterId, Cause]


class ShowQfpPuntStatisticsPerCauseClearResult(TypedDict, total=False):
    """Separate punt and inject statistics."""

    punt: CauseStats
    inject: CauseStats


def _unaligned(text: str, rx: int, width: int) -> tuple[str, str, str] | None:
    """Read compact rows or a cause extending past the Received heading."""
    name = r"\s*\d+\s+(\S+(?: \S+)*)"
    pair = re.fullmatch(rf"{name}\s+{NUMBER}(\s+){NUMBER}", text)
    if pair and (len(text) <= rx or 1 < len(pair[3]) <= width):
        if len(text) <= rx or pair.end(1) >= rx:
            return pair[1], pair[2] or "", pair[4] or ""
        return None
    # A numeric suffix in the name is not a counter when a column is blank.
    single = re.fullmatch(rf"{name}(\s+){NUMBER}", text)
    if (
        single
        and single.end(1) > rx
        and (len(single[2]) == 1 or len(single[2]) > width)
    ):
        if len(single[2]) > width:
            return single[1], "", single[3] or ""
        return single[1], single[3] or "", ""
    return None


def _cause_fields(
    lines: Lines, row: re.Match[str], header: re.Match[str]
) -> tuple[str, str, str]:
    """A cause name may end in digits or occupy the entire name column."""
    rx = header.start(1)
    text = row[0]
    name = text[row.end(1) : rx].strip()
    body = text[row.end(1) :].strip()
    if lines.next_line.startswith(" " * rx) and "  " not in body:
        name = body
        text = lines.rows.popleft()
    elif values := _unaligned(text, rx, header.start(2) - rx):
        return values
    try:
        received, sent = table_fields(text[rx:], header[0][rx:])
    except ValueError as exc:
        raise ValueError(f"Invalid cause counters: {text}") from exc
    if not received and not sent:
        raise ValueError(f"Missing cause counters: {row[0]}")
    return name, received, sent


def _cause(lines: Lines, row: re.Match[str], header: re.Match[str]) -> Cause:
    name, received, sent = _cause_fields(lines, row, header)
    cause = Cause()
    if has_value(name):
        cause["cause_name"] = name
    for value in (received, sent):
        if has_value(value) and not value.isdecimal():
            raise ValueError(f"Invalid cause counters: {row[0]}")
    if has_value(received):
        cause["packets_received"] = int(received)
    if has_value(sent):
        cause["packets_transmitted"] = int(sent)
    return cause


def _section(lines: Lines, kind: str) -> CauseStats:
    count = lines.expect(rf"\s*Number of {kind.lower()} causes\s*=\s*{NUMBER}?")
    lines.expect(rf"\s*Per {kind} Cause Statistics")
    lines.expect(r"\s*Packets\s+Packets")
    header = lines.expect(
        rf"\s*Counter ID\s+{kind} Cause Name\s+(Received)\s+(Transmitted)"
    )
    lines.expect(r"\s*-+")
    result = CauseStats(counters={})
    if count[1]:
        result["number_of_causes"] = int(count[1])
    while row := lines.take(r"\s*(\d+)\s+.+"):
        cause = _cause(lines, row, header)
        add(result["counters"], row[1], cause, row[0])
    if not result["counters"] and count[1] != "0":
        raise ValueError(f"Missing {kind} counters: {lines.next_line or count[0]}")
    return result


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active "
    "infrastructure punt statistics type per-cause clear",
)
class ShowQfpPuntStatisticsPerCauseClearParser(
    BaseParser[
        ShowQfpPuntStatisticsPerCauseClearResult,
        "ShowQfpPuntStatisticsPerCauseClearResultWithNulls",
    ]
):
    """Parse QFP per-cause punt and inject statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowQfpPuntStatisticsPerCauseClearResult:
        """Keep counter IDs local to their cause table."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.expect(r"\s*Global Per Cause Statistics")
        result = ShowQfpPuntStatisticsPerCauseClearResult()
        if lines.next_line.lstrip().startswith("Number of punt causes"):
            result["punt"] = _section(lines, "Punt")
        if lines.next_line.lstrip().startswith("Number of inject causes"):
            result["inject"] = _section(lines, "Inject")
        lines.finish()
        if not result:
            raise ValueError("Missing cause statistics")
        return result
