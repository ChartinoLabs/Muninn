"""Parse IOS-XR show rcmd isis <instance> event spf {last <count>|<run>} detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import IsisInstance, NodeLocation, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._rcmd import (
    PERCENT,
    TIME,
    Priority,
    ProgramTimes,
    SpfRun,
    Stage,
    instances,
    program_times,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_isis_event_spf_detail import ResultWithNulls


LspId = Annotated[str, SchemaDoc("IS-IS LSP identifier.")]


class Lsp(TypedDict):
    """Trigger or processed LSP."""

    sequence: NotRequired[int]
    change_type: str
    time: str


class Changes(TypedDict, total=False):
    """Counts of changed nodes or routes."""

    added: int
    deleted: int
    modified: int


class Nodes(Changes, total=False):
    """Node statistics for one SPF run."""

    reachable: int
    unreachable: int
    touched: int


class Coverage(TypedDict, total=False):
    """FRR counts and percentage across the routing table."""

    total: int
    full: int
    partial: int
    total_percent: float


class Summary(TypedDict):
    """Route changes, coverage, and programming times."""

    route_count: Changes
    frr_coverage: NotRequired[Coverage]
    program_times: NotRequired[ProgramTimes]


class Timing(TypedDict, total=False):
    """Start and end offsets and elapsed time."""

    start_ms: int
    end_ms: int
    duration_ms: int


class Card(Timing):
    """Programming interval and line card flag."""

    flag: str


class Detail(TypedDict):
    """Programming timeline and changed leaf networks."""

    route_count: Changes
    program_times: NotRequired[ProgramTimes]
    stages: dict[Stage, Timing]
    ip_path: NotRequired[dict[NodeLocation, Card]]
    mpls_path: NotRequired[dict[NodeLocation, Card]]
    leaf_networks_added: NotRequired[list[str]]
    leaf_networks_deleted: NotRequired[list[str]]


class Run(TypedDict):
    """SPF trigger, summary, and optional per-priority timelines."""

    status: NotRequired[str]
    topology: str
    level: str
    type: str
    trigger_time: str
    trigger_reasons: list[str]
    wait_ms: NotRequired[int]
    start_ms: NotRequired[int]
    duration_ms: NotRequired[int]
    trigger_lsp: NotRequired[dict[LspId, Lsp]]
    node_stats: NotRequired[Nodes]
    summary: NotRequired[dict[Priority, Summary]]
    details: NotRequired[dict[Priority, Detail]]
    lsp_processed: NotRequired[dict[LspId, Lsp]]
    lsp_regenerated: NotRequired[dict[LspId, Lsp]]


class Result(TypedDict):
    """SPF details by instance and run number."""

    instances: dict[IsisInstance, dict[SpfRun, Run]]


_CHANGES = rf"\s+Added:\s+{NUMBER}\s+Deleted:\s+{NUMBER}\s+Modified:\s+{NUMBER}"
_INTERVAL = rf"\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}"
_RUN = r"([~^#*]?)Run:\s+(\d+)\s+Topology:\s+(\S+)\s+Level:\s+(\S+)\s+Type:\s+(\S+)"


def _lsps(lines: Lines, label: str, time: str) -> dict[str, Lsp]:
    result: dict[str, Lsp] = {}
    if lines.take("-"):
        return result
    while row := lines.take(
        rf"{label}:\s+(\S+)\s+Seq: {NUMBER}\s+Change-type: (\S+)\s+{time}: ({TIME})"
    ):
        check_new(result, row[1], row[0])
        result[row[1]] = Lsp(
            change_type=row[3], time=row[4], **numbers(sequence=row[2])
        )
    if not result:
        raise ValueError(lines.line or f"Missing {label}")
    return result


def _counts(lines: Lines, label: str) -> Changes:
    row = lines.require(label + _CHANGES)
    return Changes(**numbers(added=row[1], deleted=row[2], modified=row[3]))


def _summary(lines: Lines) -> dict[str, Summary]:
    priorities: dict[str, Summary] = {}
    # A priority with a timeline follows the summary at a shallower indent.
    indent = lines.indent
    while lines.indent == indent and (row := lines.take(r"Priority:\s+(\S+)")):
        check_new(priorities, row[1], row[0])
        changes = _counts(lines, "Route Count:")
        entry = priorities[row[1]] = Summary(route_count=changes)
        if cov := lines.take(
            rf"FRR Coverage:\s+Total:\s+{NUMBER}\s+Full:\s+{NUMBER}"
            rf"\s+Partial:\s+{NUMBER}\s+Total:\s+{PERCENT}"
        ):
            coverage = entry["frr_coverage"] = Coverage(
                **numbers(total=cov[1], full=cov[2], partial=cov[3])
            )
            if cov[4]:
                coverage["total_percent"] = float(cov[4])
        if times := program_times(lines):
            entry["program_times"] = times
    if not priorities:
        raise ValueError(lines.line or "Missing priority summary")
    return priorities


def _networks(lines: Lines) -> list[str]:
    if lines.take("-"):
        return []
    prefixes: list[str] = []
    while row := lines.take(rf"{IPV4_PREFIX}(?:\s+{IPV4_PREFIX})*"):
        prefixes.extend(row[0].split())
    if not prefixes:
        raise ValueError(lines.line or "Missing leaf networks")
    return prefixes


def _detail(lines: Lines) -> Detail:
    entry = Detail(route_count=_counts(lines, "Route Count:"), stages={})
    if times := program_times(lines):
        entry["program_times"] = times
    lines.require(r"Details:\s+Start\s+End\s+Duration")
    while row := lines.take(r"([^:]+?):?" + _INTERVAL):
        check_new(entry["stages"], row[1], row[0])
        entry["stages"][row[1]] = Timing(
            **numbers(start_ms=row[2], end_ms=row[3], duration_ms=row[4])
        )
    for label, key in (("IP", "ip_path"), ("MPLS", "mpls_path")):
        if lines.take(rf"LC Details\({label} Path\):"):
            cards: dict[str, Card] = {}
            while card := lines.take(r"(\S+)\s+(\S+/\S+)" + _INTERVAL):
                check_new(cards, card[2], card[0])
                cards[card[2]] = Card(
                    flag=card[1],
                    **numbers(start_ms=card[3], end_ms=card[4], duration_ms=card[5]),
                )
            entry[key] = cards
    if lines.take("Leaf Networks Added:"):
        entry["leaf_networks_added"] = _networks(lines)
    if lines.take("Leaf Networks Deleted:"):
        entry["leaf_networks_deleted"] = _networks(lines)
    return entry


def _run(lines: Lines, row: re.Match[str]) -> Run:
    trigger = lines.require(rf"Trigger:\s+({TIME})\s+Trigger:\s+(.+)")
    timing = lines.require(
        rf"Wait:\s+{NUMBER}\s+Start:\s+{NUMBER}\s+Duration:\s+{NUMBER}"
    )
    run = Run(
        topology=row[3],
        level=row[4],
        type=row[5],
        trigger_time=trigger[1],
        trigger_reasons=trigger[2].split(),
        **numbers(wait_ms=timing[1], start_ms=timing[2], duration_ms=timing[3]),
    )
    if row[1]:
        run["status"] = row[1]
    if lines.line.startswith("Trigger LSP:"):
        run["trigger_lsp"] = _lsps(lines, "Trigger LSP", "Time")
    if lines.line.startswith("Node Stats:"):
        changes = _counts(lines, "Node Stats:")
        nodes = lines.require(
            rf"Reachable:\s+{NUMBER}\s+Unreachable:\s+{NUMBER}\s+Touched:\s+{NUMBER}"
        )
        run["node_stats"] = Nodes(
            **changes,
            **numbers(reachable=nodes[1], unreachable=nodes[2], touched=nodes[3]),
        )
    if lines.take("Summary:"):
        run["summary"] = _summary(lines)
    while priority := lines.take(r"Priority:\s+(\S+)"):
        details = run.setdefault("details", {})
        check_new(details, priority[1], priority[0])
        details[priority[1]] = _detail(lines)
    if lines.take("LSP Processed:"):
        run["lsp_processed"] = _lsps(lines, "Id", "Recv-Time")
    if lines.take("LSP Regenerated:"):
        run["lsp_regenerated"] = _lsps(lines, "Id", "Recv-Time")
    return run


def _table(lines: Lines) -> dict[str, Run]:
    lines.require("SPF Info:")
    runs: dict[str, Run] = {}
    while row := lines.take(_RUN):
        check_new(runs, row[2], row[0])
        runs[row[2]] = _run(lines, row)
    if not runs:
        raise ValueError(lines.line or "Missing SPF run")
    return runs


@register(
    OS.CISCO_IOSXR,
    r"show rcmd isis (?P<instance>[^\s|]+) event spf (?:last "
    r"(?P<count>\d+)|(?P<run>\d+)) detail",
    doc_template="show rcmd isis <instance> event spf {last <count>|<run>} detail",
)
class ShowRcmdIsisEventSpfDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd isis <instance> event spf {last <count>|<run>} detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        lines.require("Event Status: .+")
        lines.require("FRR Coverage: .+")
        lines.require("SPF Trigger reason:")
        while lines.take(r"\w+ - .+"):
            pass
        names = instances(lines, r"ISIS process:\s+(\S+)")
        return Result(instances={name: _table(lines) for name in names})
