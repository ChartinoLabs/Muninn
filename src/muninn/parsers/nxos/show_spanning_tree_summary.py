"""Parse NX-OS 'show spanning-tree summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines, placeholder
from muninn.parsers.nxos._fields import add_field, counter_cells
from muninn.parsers.nxos._spanning_tree import Fields, InstanceName
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_spanning_tree_summary import (
        ShowSpanningTreeSummaryResultWithNulls,
    )


class StpDefaults(TypedDict, total=False):
    """Global port defaults and feature states."""

    port_type_default: str
    portfast_edge_bpdu_guard_default: str
    portfast_edge_bpdu_filter_default: str
    bridge_assurance: str
    loopguard_default: str
    pvst_simulation: str
    vpc_peer_switch: str
    stp_lite: str


class PortCounts(TypedDict, total=False):
    """Ports in each spanning-tree state."""

    blocking: int
    listening: int
    learning: int
    forwarding: int
    stp_active: int


class StpSummary(PortCounts, total=False):
    """Reported totals and instance count."""

    total_instances: int
    instance_type: str


class ShowSpanningTreeSummaryResult(TypedDict, total=False):
    """Global spanning-tree settings and port counts."""

    mode: str
    standard: str
    root_bridge_for: list[str]
    defaults: StpDefaults
    pathcost_method: str
    instances: dict[InstanceName, PortCounts]
    summary: StpSummary


_DEFAULTS = {
    "Port Type Default": "port_type_default",
    "Edge Port [PortFast] BPDU Guard Default": "portfast_edge_bpdu_guard_default",
    "Edge Port [PortFast] BPDU Filter Default": "portfast_edge_bpdu_filter_default",
    "Bridge Assurance": "bridge_assurance",
    "Loopguard Default": "loopguard_default",
    "PVST Simulation": "pvst_simulation",
    "vPC peer-switch": "vpc_peer_switch",
    "STP-Lite": "stp_lite",
}
_COLUMNS = ("blocking", "listening", "learning", "forwarding", "stp_active")


def _setting(data: Fields, line: str) -> None:
    if match := re.fullmatch(r"Switch is in (\S+) mode \((.+)\)", line):
        add_field(data, ShowSpanningTreeSummaryResult, "mode", match[1], line)
        add_field(data, ShowSpanningTreeSummaryResult, "standard", match[2], line)
    elif line.startswith("Root bridge for:"):
        value = line.partition(":")[2].strip()
        if not placeholder(value):
            insert(data, "root_bridge_for", value.split(", "), line)
    elif match := re.fullmatch(r"(.+?)\s+is (.+)", line):
        if match[1] == "Pathcost method used":
            add_field(
                data, ShowSpanningTreeSummaryResult, "pathcost_method", match[2], line
            )
        elif match[1] in _DEFAULTS:
            add_field(
                cast(Fields, data.setdefault("defaults", {})),
                StpDefaults,
                _DEFAULTS[match[1]],
                match[2],
                line,
            )
        else:
            raise ValueError(f"Unexpected setting: {line}")
    else:
        raise ValueError(f"Invalid spanning-tree setting: {line}")


@register(OS.CISCO_NXOS, "show spanning-tree summary")
class ShowSpanningTreeSummaryParser(
    BaseParser[ShowSpanningTreeSummaryResult, "ShowSpanningTreeSummaryResultWithNulls"]
):
    """Parse 'show spanning-tree summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.STP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeSummaryResult:
        """Read the CLI output."""
        data: Fields = {}
        rows: dict[str, PortCounts] = {}
        positions: tuple[int, ...] = ()
        for line in lines(output, "show spanning-tree summary"):
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if (
                " ".join(line.split())
                == "Name Blocking Listening Learning Forwarding STP Active"
            ):
                positions = tuple(
                    line.index(word) + len(word)
                    for word in (
                        "Blocking",
                        "Listening",
                        "Learning",
                        "Forwarding",
                        "Active",
                    )
                )
            elif not positions:
                _setting(data, line)
            elif match := re.fullmatch(
                r"(\d+|--?|N/A|unknown|none|not set)\s+(\S+)\s+(.+)", line, re.I
            ):
                summary: Fields = {}
                add_field(summary, StpSummary, "total_instances", match[1], line)
                add_field(summary, StpSummary, "instance_type", match[2], line)
                cells = counter_cells(line, positions, match.end(2))
                summary.update(counts(_COLUMNS, cells, line))
                insert(data, "summary", summary, line)
            else:
                name = line.split()[0]
                if name == line:
                    raise ValueError(f"Invalid instance row: {line}")
                cells = counter_cells(line, positions, len(name))
                insert(
                    rows, name, cast(PortCounts, counts(_COLUMNS, cells, line)), line
                )
        if not rows:
            raise ValueError("Missing spanning-tree summary rows")
        data["instances"] = rows
        return cast(ShowSpanningTreeSummaryResult, data)
