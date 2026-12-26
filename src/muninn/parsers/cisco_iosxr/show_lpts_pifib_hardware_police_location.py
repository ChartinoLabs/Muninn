"""Parser for 'show lpts pifib hardware police location' on Cisco IOS-XR.

Displays per-flow-type LPTS (Local Packet Transport Services) policer
statistics from the hardware PIFIB (Pre-IFIB) table on a given line card.

Each flow type has a policer with a current rate, default rate, and
accepted/dropped packet counters.  The output also includes summary
statistics for deleted entries.
"""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder, without_prompt

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lpts_pifib_hardware_police_location import (
        ShowLptsPifibHardwarePoliceLocationResultWithNulls,
    )

FlowType = Annotated[str, SchemaDoc("LPTS flow type.")]


class FlowTypeEntry(TypedDict):
    """Schema for a single LPTS flow type policer entry."""

    priority: NotRequired[str]
    policer_type: NotRequired[int]
    sw_police_id: NotRequired[int]
    hw_policer_addr: NotRequired[str]
    type: str
    current_rate: int
    burst: NotRequired[int]
    default_rate: NotRequired[int]
    static_avgrate: NotRequired[int]
    accepted: int
    dropped: int
    tos_value: str


class StatisticsEntry(TypedDict, total=False):
    """Schema for the summary statistics block."""

    packets_accepted_by_deleted_entries: int
    packets_dropped_by_deleted_entries: int
    run_out_of_statistics_counter_errors: int
    last_cleared: str


class ShowLptsPifibHardwarePoliceLocationResult(TypedDict):
    """Schema for 'show lpts pifib hardware police location' parsed output."""

    node: str
    burst_ms: NotRequired[int]
    flow_types: dict[FlowType, FlowTypeEntry]
    statistics: NotRequired[StatisticsEntry]


# Header: "Node 0/7/CPU0:"
_NODE_RE = re.compile(r"^\s*Node\s+(?P<node>\S+?):\s*$")

# Burst line: "Burst = 100ms for all flow types"
_BURST_RE = re.compile(r"^\s*Burst\s*=\s*(?P<burst>\d+)ms\b")

# Flow type data line — columns are whitespace-separated:
# FlowType  PolicerNum  PolicerType  CurRate  DefRate  Accepted  Dropped  TOS
_FLOW_RE = re.compile(
    r"^(?P<flow>\S+)"
    r"\s+(?P<policer_type>\d+)"
    r"\s+(?P<type>\S+)"
    r"\s+(?P<cur_rate>\d+)"
    r"\s+(?P<def_rate>\d+)"
    r"\s+(?P<accepted>\d+)"
    r"\s+(?P<dropped>\d+)"
    r"\s+(?P<tos>\S+)\s*$",
    re.I,
)

# XRv 9000 layout, with a priority, the software and hardware policer and a burst:
# flow_type  priority  sw_police_id  hw_policer_addr  Cur. Rate  burst
# static_avgrate  avgrate_type  AggrAccepts  AggrDrops  TOS Value
_AGGREGATE_FLOW_RE = re.compile(
    r"^(?P<flow>\S+)"
    r"\s+(?P<priority>[a-z]+)"
    r"\s+(?P<sw_police_id>\d+)"
    r"\s+(?P<hw_policer_addr>\S+)"
    r"\s+(?P<cur_rate>\d+)"
    r"\s+(?P<burst>\d+)"
    r"\s+(?P<static_avgrate>\d+)"
    r"\s+(?P<type>\S+)"
    r"\s+(?P<accepted>\d+)"
    r"\s+(?P<dropped>\d+)"
    r"\s+(?P<tos>\S+)$",
    re.I,
)
_HEADING_RE = re.compile(r"^flow_?type\s", re.I)

# Statistics lines
_STAT_ACCEPTED_RE = re.compile(r"^Packets accepted by deleted entries:\s*(?P<val>\d+)")
_STAT_DROPPED_RE = re.compile(r"^Packets dropped by deleted entries:\s*(?P<val>\d+)")
_STAT_COUNTER_ERR_RE = re.compile(
    r"^Run out of statistics counter errors:\s*(?P<val>\d+)"
)


_STAT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (_STAT_ACCEPTED_RE, "packets_accepted_by_deleted_entries"),
    (_STAT_DROPPED_RE, "packets_dropped_by_deleted_entries"),
    (_STAT_COUNTER_ERR_RE, "run_out_of_statistics_counter_errors"),
]


def _parse_flow_entry(stripped: str, flow_types: dict[str, FlowTypeEntry]) -> bool:
    """Try to parse a flow type data line and add it to *flow_types*.

    Returns True if the line was consumed.
    """
    m = _FLOW_RE.match(stripped) or _AGGREGATE_FLOW_RE.match(stripped)
    if not m:
        return False
    if m["flow"] in flow_types:
        msg = f"Repeated flow type: {stripped}"
        raise ValueError(msg)
    entry = FlowTypeEntry(
        type=m["type"],
        current_rate=int(m["cur_rate"]),
        accepted=int(m["accepted"]),
        dropped=int(m["dropped"]),
        tos_value=m["tos"],
    )
    if m.re is _FLOW_RE:
        entry["policer_type"] = int(m["policer_type"])
        entry["default_rate"] = int(m["def_rate"])
    else:
        entry["priority"] = m["priority"]
        entry["sw_police_id"] = int(m["sw_police_id"])
        entry["hw_policer_addr"] = m["hw_policer_addr"]
        entry["burst"] = int(m["burst"])
        entry["static_avgrate"] = int(m["static_avgrate"])
    flow_types[m["flow"]] = entry
    return True


def _parse_statistics_line(
    stripped: str,
    statistics: dict[str, int | str],
) -> bool:
    """Try to parse a statistics line and update *statistics*.

    Returns True if the line was consumed.
    """
    if cleared := re.fullmatch(r"Statistics last cleared:\s*(.+)", stripped):
        check_new(statistics, "last_cleared", stripped)
        if not placeholder(cleared[1]):
            statistics["last_cleared"] = cleared[1]
        return True
    for pattern, key in _STAT_PATTERNS:
        m = pattern.match(stripped)
        if m:
            statistics[key] = int(m.group("val"))
            return True
    return False


@register(
    OS.CISCO_IOSXR,
    r"show lpts pifib hardware police location (?P<location>[^\s|]+)",
    doc_template="show lpts pifib hardware police location <location>",
)
class ShowLptsPifibHardwarePoliceLocationParser(
    BaseParser[
        "ShowLptsPifibHardwarePoliceLocationResult",
        "ShowLptsPifibHardwarePoliceLocationResultWithNulls",
    ],
):
    """Parser for 'show lpts pifib hardware police location' on IOS-XR.

    Parses per-flow-type LPTS policer entries and summary statistics
    from the hardware PIFIB table.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def _parse_header(cls, lines: list[str]) -> tuple[str, int | None]:
        """Extract node identifier and burst value from header lines.

        Returns:
            Tuple of (node, burst_ms), with None for a burst that isn't printed.

        Raises:
            ValueError: If the node cannot be found.
        """
        node: str | None = None
        burst_ms: int | None = None

        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            if node is None:
                if m := _NODE_RE.match(stripped):
                    node = m.group("node")
                    continue
            if burst_ms is None:
                if m := _BURST_RE.match(stripped):
                    burst_ms = int(m.group("burst"))
                    break

        if node is None:
            msg = "No node identifier found in output"
            raise ValueError(msg)

        return node, burst_ms

    @classmethod
    def parse(cls, output: str) -> ShowLptsPifibHardwarePoliceLocationResult:
        """Parse LPTS PIFIB hardware police location output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed LPTS policer information keyed by flow type name.

        Raises:
            ValueError: If the node or a flow type row cannot be parsed.
        """
        lines = without_prompt(output).splitlines()
        node, burst_ms = cls._parse_header(lines)

        flow_types: dict[str, FlowTypeEntry] = {}
        statistics: dict[str, int | str] = {}
        in_table = False

        for line in lines:
            stripped = line.strip()
            if not stripped.strip("- "):
                continue
            if _HEADING_RE.match(stripped):
                in_table = True
            elif stripped == "statistics:":
                in_table = False
            elif _parse_flow_entry(stripped, flow_types):
                continue
            elif not _parse_statistics_line(stripped, statistics) and in_table:
                msg = f"Unreadable flow type: {stripped}"
                raise ValueError(msg)

        if not flow_types:
            msg = "No flow type entries found in output"
            raise ValueError(msg)

        result: ShowLptsPifibHardwarePoliceLocationResult = {
            "node": node,
            "flow_types": flow_types,
        }
        if burst_ms is not None:
            result["burst_ms"] = burst_ms

        if statistics:
            result["statistics"] = cast(StatisticsEntry, statistics)

        return result
