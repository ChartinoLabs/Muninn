"""Parse IOS-XR show isis spf-log detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, IsisInstance, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import MISSING, NUMBER, Lines, numbers
from .show_isis_spf_log import EventDate, EventTime, LevelNumber

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_spf_log_detail import ResultWithNulls


Priority = Annotated[str, SchemaDoc("Prefix priority or All Priorities.")]


class Timing(TypedDict, total=False):
    """Elapsed time and CPU usage for one stage."""

    real_ms: int
    cpu_ms: int


class Counts(TypedDict, total=False):
    """Reachability counts."""

    reach: int
    unreach: int
    total: int


class Results(TypedDict):
    """Calculation results by prefix priority."""

    nodes: Counts
    prefix_items: dict[Priority, Counts]
    prefix_routes: dict[Priority, Counts]


class Event(TypedDict):
    """One detailed route calculation."""

    calculation_type: str
    time_ms: NotRequired[int]
    total_nodes: NotRequired[int]
    trigger_count: NotRequired[int]
    triggers: NotRequired[list[str]]
    first_trigger_lsp: NotRequired[str]
    delay_since_first_trigger_ms: NotRequired[int]
    delay_since_last_calculation_ms: NotRequired[int]
    new_lsp_arrivals: NotRequired[int]
    sr_uloop: NotRequired[str]
    next_wait_interval_ms: NotRequired[int]
    interrupted: NotRequired[str]
    rib_batches: NotRequired[int]
    rib_batches_by_priority: NotRequired[dict[Priority, int]]
    spt_calculation: NotRequired[Timing]
    prefix_updates: NotRequired[Timing]
    route_update: NotRequired[Timing]
    full_calculation: NotRequired[Timing]
    results: NotRequired[Results]


class Result(TypedDict):
    """Events by instance, level, topology, date, and time."""

    instances: dict[
        IsisInstance,
        dict[LevelNumber, dict[AddressFamily, dict[EventDate, dict[EventTime, Event]]]],
    ]


_COUNTS = rf"\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}"


def _fill_blank_counts(output: str) -> str:
    """Mark empty, right-aligned columns before Lines strips indentation."""
    rows = output.expandtabs().splitlines()
    ends: list[int] = []
    for i, row in enumerate(rows):
        if row.split() == ["Reach", "Unreach", "Total"]:
            ends = [m.end() for m in re.finditer(r"\S+", row)]
        elif ends and (
            m := re.fullmatch(r"(\s*(?:Nodes|.+ Priorit(?:y|ies)):?)\s+(.*)", row)
        ):
            if 0 < len(m[2].split()) < 3:
                cells = [
                    row[start:end].strip() or "-"
                    for start, end in zip([m.end(1), *ends[:2]], ends, strict=True)
                ]
                if not row[ends[-1] :].strip() and all(
                    re.fullmatch(NUMBER, c) for c in cells
                ):
                    rows[i] = " ".join([m[1], *cells])
    return "\n".join(rows)


def _counts(row: re.Match[str]) -> Counts:
    return Counts(**numbers(reach=row[2], unreach=row[3], total=row[4]))


def _priorities(lines: Lines) -> dict[str, Counts]:
    result: dict[str, Counts] = {}
    while row := lines.take(r"(.+? Priorit(?:y|ies)):?" + _COUNTS):
        check_new(result, row[1], row[0])
        result[row[1]] = _counts(row)
    return result


def _results(lines: Lines) -> Results:
    lines.require(r"Reach\s+Unreach\s+Total")
    nodes = _counts(lines.require(r"(Nodes):" + _COUNTS))
    lines.require(r"Prefixes \(Items\)")
    items = _priorities(lines)
    lines.require(r"Prefixes \(Routes\)")
    return Results(nodes=nodes, prefix_items=items, prefix_routes=_priorities(lines))


def _timing(lines: Lines) -> Timing:
    cpu = lines.require(rf"CPU Time:\s+{NUMBER}(?:ms)?")
    real = lines.require(rf"Real Time:\s+{NUMBER}(?:ms)?")
    return Timing(**numbers(cpu_ms=cpu[1], real_ms=real[1]))


def _timing_row(lines: Lines, label: str) -> Timing:
    row = lines.require(label + rf":\s+{NUMBER}\s+{NUMBER}")
    return Timing(**numbers(real_ms=row[1], cpu_ms=row[2]))


def _details(lines: Lines, event: Event) -> None:
    if (m := lines.take(r"Interrupted:\s+(.+)")) and not placeholder(m[1]):
        event["interrupted"] = m[1]
    if m := lines.take(rf"RIB Batches:\s+{NUMBER}(?: \((.+)\))?"):
        if m[1].isdecimal():
            event["rib_batches"] = int(m[1])
        if m[2]:
            counts: dict[str, int] = {}
            for item in m[2].split(","):
                if not (pair := re.fullmatch(r"(\d+) (\S+)", item.strip())):
                    raise ValueError(m[0])
                check_new(counts, pair[2], m[0])
                counts[pair[2]] = int(pair[1])
            event["rib_batches_by_priority"] = counts
    if lines.take(r"Timings \(ms\):\s+\+-+Total-+\+"):
        lines.require(r"Real\s+CPU")
        check_new(event, "spt_calculation", lines.line)
        event["spt_calculation"] = _timing_row(lines, "SPT Calculation")
        if lines.line.startswith("Route Update:"):
            event["route_update"] = _timing_row(lines, "Route Update")
        lines.require(r"-+\s+-+")
        event["full_calculation"] = _timing_row(lines, "Full Calculation")
    if lines.take("Results"):
        event["results"] = _results(lines)


def _event(lines: Lines, row: re.Match[str]) -> Event:
    trigger_text = re.sub(rf"^{MISSING}(?:\s+|$)", "", row[6])
    triggers = [value for value in trigger_text.split() if not placeholder(value)]
    delay = lines.require(rf"Delay:\s+{NUMBER}(?:ms)? \(since first trigger\)")
    previous = lines.take(rf"{NUMBER}(?:ms)? \(since end of last calculation\)")
    spt = _timing(lines) if lines.take("SPT Calculation") else None
    updates = _timing(lines) if lines.take("Prefix Updates") else None
    arrivals = lines.require(rf"New LSP Arrivals:\s+{NUMBER}")
    uloop = lines.take(r"SR uloop:\s+(.+)")
    interval = lines.require(rf"Next Wait Interval:\s+{NUMBER}(?:ms)?")
    event = Event(
        calculation_type=row[2],
        **numbers(
            time_ms=row[3],
            total_nodes=row[4],
            trigger_count=row[5],
            delay_since_first_trigger_ms=delay[1],
            new_lsp_arrivals=arrivals[1],
            next_wait_interval_ms=interval[1],
            delay_since_last_calculation_ms=previous[1] if previous else None,
        ),
    )
    if triggers and re.search(r"\.[\da-fA-F]+-[\da-fA-F]+$", triggers[0]):
        event["first_trigger_lsp"] = triggers.pop(0)
    if triggers:
        event["triggers"] = triggers
    if spt:
        event["spt_calculation"] = spt
    if updates:
        event["prefix_updates"] = updates
    if uloop and not placeholder(uloop[1]):
        event["sr_uloop"] = uloop[1]
    _details(lines, event)
    return event


def _log(lines: Lines) -> dict[str, dict[str, Event]]:
    lines.require(r"Time\s+Total\s+Trig\.?")
    lines.require(
        r"Timestamp\s+Type\s+\(ms\)\s+Nodes\s+Count\s+First Trigger LSP\s+Triggers"
    )
    lines.take(r"[-\s]+")
    dates: dict[str, dict[str, Event]] = {}
    while date := lines.take(r"(?:--- )?(\w+ \w+\s+\d+ \d{4})(?: ---)?"):
        events = dates.setdefault(date[1], {})
        while row := lines.take(
            rf"(\d+:\d+:\d+\.\d+)\s+(\S+)\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}\s+(.+)"
        ):
            check_new(events, row[1], row[0])
            events[row[1]] = _event(lines, row)
        if not events:
            raise ValueError(lines.line or "Missing SPF events")
    if not dates:
        raise ValueError(lines.line or "Missing SPF date")
    return dates


@register(OS.CISCO_IOSXR, "show isis spf-log detail")
class ShowIsisSpfLogDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show isis spf-log detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(_fill_blank_counts(output))
        result = Result(instances={})
        while lines.line:
            m = lines.require(r"IS-?IS (\S+) Level (\d+) (.+) Route Calculation Log")
            tables = result["instances"].setdefault(m[1], {}).setdefault(m[2], {})
            check_new(tables, m[3], m[0])
            tables[m[3]] = _log(lines)
        if not result["instances"]:
            raise ValueError("Missing IS-IS log")
        return result
