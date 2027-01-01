"""Parse IOS-XR redundancy roles, readiness, and reload history."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import NodeLocation, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, fields
from ._igp_lines import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_redundancy import ShowRedundancyResultWithNulls

EventName = Annotated[str, SchemaDoc("Event name before the timestamp.")]
NodeRole = Annotated[str, SchemaDoc("Node role, either `Active` or `Standby`.")]
JobId = Annotated[str, SchemaDoc("Job ID.")]


class ReloadHistory(TypedDict, total=False):
    """Event timestamps and their separately reported relative times."""

    events: dict[EventName, str]
    event_ages: dict[EventName, str]
    switchover_count: int
    reload_reasons: dict[NodeRole, str]


class NsrReason(TypedDict):
    """One job preventing NSR readiness and its optional transition time."""

    name: NotRequired[str]
    reason: NotRequired[str]
    not_ready_set: NotRequired[str]
    not_ready_set_ago: NotRequired[str]


class RedundancyNode(TypedDict):
    """One node's redundancy state and any reported history."""

    role: str
    has_partner: NotRequired[bool]
    partner_node: NotRequired[str]
    partner_role: NotRequired[str]
    standby_ready: NotRequired[bool]
    nsr_ready: NotRequired[bool]
    standby_status: NotRequired[str]
    nsr_status: NotRequired[str]
    active_rmf_state: NotRequired[int]
    active_rmf_state_name: NotRequired[str]
    active_rmf_state_for_nsr: NotRequired[str]
    standby_readiness_message: NotRequired[str]
    nsr_not_ready_reason: NotRequired[str]
    standby_not_nsr_ready: NotRequired[dict[NodeLocation, dict[JobId, NsrReason]]]
    reload_and_boot_info: NotRequired[ReloadHistory]


class ShowRedundancyResult(TypedDict):
    """Redundancy sections keyed by the reporting node's location."""

    nodes: dict[NodeLocation, RedundancyNode]


_SECTION = re.compile(r"Redundancy information for node (\S+):")
_NODE = re.compile(
    r"(?:This )?[Nn]ode \(?(?P<node>[^ ()]+)\)? is in (?P<role>\S+) role"
)
_PARTNER = re.compile(r"Partner node \((?P<node>[^)]+)\) is in (?P<role>\S+) role")
_NO_PARTNER = re.compile(r"Node (?P<node>\S+) has no valid partner")
_STANDBY = re.compile(
    r"Standby node in \(?(?P<node>[^ ()]+)\)? is (?P<status>.+)", re.IGNORECASE
)
_TIME = (
    r"(?P<time>(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) .*?\d{4})"
    r":(?: +(?P<age>.+ ago))?"
)
_EVENT = re.compile(rf"(?P<event>\S.*?) {_TIME}")
_SWITCHOVERS = re.compile(rf"There ha(?:s|ve) been {NUMBER} switch-overs? since reload")
_REASON = re.compile(r'(Active|Standby) node reload(?: "([^"]*)")?')
_HISTORY_LINE = re.compile(
    r'(?:Active|Standby) node reload(?: "|$)'
    r"|There ha(?:s|ve) been .* switch-overs? since reload$"
    r"|(?:\S+ reloaded|Active node booted|Standby node boot|Last switch-over"
    r"|Standby node last went (?:not )?\S+) (?:\S+$|.*\d+:\d+)"
)
_DETAILS = (
    r"Current active rmf state: (?P<n_active_rmf_state>\S+) "
    r"\((?P<active_rmf_state_name>[^()]+)\)",
    r"Current active rmf state for NSR: (?P<active_rmf_state_for_nsr>.+)",
    r"(?P<standby_readiness_message>All standby not-ready bits .+)",
    r"(?P<nsr_not_ready_reason>NSR not ready since .+)",
)
_REASON_HEADER = r"<jid>\s+<node>\s+<name>\s+Reason for standby not NSR-ready"
_REASON_ROW = r"\s*(\d+)\s+(\d+/\S+)\s+(\S+)(?:\s+(.+))?"
_INCOMPLETE_ROW = re.compile(
    r"Not ready set(?:$| \S+$| .*\d+:\d+)|\d+\s+\d+/|\S+\s{2,}\d+/\S+\s{2,}\S+\s+"
)


def _parse_readiness(line: str, status: str, current: RedundancyNode) -> None:
    if not populated(status):
        return
    if status.lower() in ("ready", "not ready"):
        check_new(current, "standby_ready", line)
        current["standby_ready"] = status.lower() == "ready"
    elif status.lower() in ("nsr-ready", "not nsr-ready"):
        check_new(current, "nsr_ready", line)
        current["nsr_ready"] = status.lower() == "nsr-ready"
    elif status.lower().removeprefix("not ").startswith("nsr-"):
        check_new(current, "nsr_status", line)
        current["nsr_status"] = status
    else:
        check_new(current, "standby_status", line)
        current["standby_status"] = status


def _parse_status(line: str, node: str, current: RedundancyNode) -> None:
    """Associate a partner or readiness line with its reporting node."""
    if match := _PARTNER.fullmatch(line):
        check_new(current, "has_partner", line)
        current["has_partner"] = True
        current["partner_node"] = match["node"]
        current["partner_role"] = match["role"]
    elif match := _NO_PARTNER.fullmatch(line):
        check_new(current, "has_partner", line)
        if match["node"] != node:
            raise ValueError(line)
        current["has_partner"] = False
    elif match := _STANDBY.fullmatch(line):
        if match["node"] not in (node, current.get("partner_node")):
            raise ValueError(line)
        _parse_readiness(line, match["status"], current)


def _parse_history(line: str, history: ReloadHistory) -> None:
    if match := _REASON.fullmatch(line):
        reason = (match[2] or "").strip()
        if populated(reason):
            reasons = history.setdefault("reload_reasons", {})
            check_new(reasons, match[1], line)
            reasons[match[1]] = reason
    elif match := _SWITCHOVERS.fullmatch(line):
        check_new(history, "switchover_count", line)
        if match[1].isdecimal():
            history["switchover_count"] = int(match[1])
    elif match := _EVENT.fullmatch(line):
        event = match["event"]
        events = history.setdefault("events", {})
        check_new(events, event, line)
        events[event] = match["time"]
        if match["age"]:
            history.setdefault("event_ages", {})[event] = match["age"]
    elif _HISTORY_LINE.match(line):
        raise ValueError(line)


def _job(match: re.Match[str], reason_column: int) -> NsrReason:
    """A blank name leaves the reason in its original column."""
    name, reason = match[3], match[4]
    if match.start(3) >= reason_column:
        name, reason = None, match[0][match.start(3) :]
    entry = NsrReason()
    if populated(name):
        entry["name"] = name
    if populated(reason):
        entry["reason"] = reason
    if not entry:
        raise ValueError(match[0])
    return entry


def _parse_reasons(lines: Lines, current: RedundancyNode, reason_column: int) -> None:
    """Read the NSR table, keeping each transition with its own job."""
    jobs: dict[str, dict[str, NsrReason]] = {}
    entry = None
    while lines.line and not _end_of_reasons(lines.line):
        indent = lines.indent
        line = lines.require(r".+")[0]
        if match := re.fullmatch(_REASON_ROW, " " * indent + line):
            jid, location = match[1], match[2]
            entries = jobs.setdefault(location, {})
            check_new(entries, jid, line)
            entry = _job(match, reason_column)
            entries[jid] = entry
        elif when := re.fullmatch(rf"Not ready set {_TIME}", line):
            if entry is None:
                raise ValueError(line)
            entry["not_ready_set"] = when["time"]
            if when["age"]:
                entry["not_ready_set_ago"] = when["age"]
            entry = None
        elif _INCOMPLETE_ROW.match(line):
            raise ValueError(line)
        elif (
            entry is not None
            and "reason" not in entry
            and indent >= reason_column > lines.indent
        ):
            entry["reason"] = line
    if jobs:
        current["standby_not_nsr_ready"] = jobs


def _end_of_reasons(line: str) -> bool:
    return bool(
        line.lower() == "reload and boot info"
        or _HISTORY_LINE.match(line)
        or _PARTNER.fullmatch(line)
        or _NO_PARTNER.fullmatch(line)
        or _STANDBY.fullmatch(line)
        or _SECTION.fullmatch(line)
        or _NODE.fullmatch(line)
    )


def _parse_line(
    lines: Lines,
    node: str,
    current: RedundancyNode | None,
    history: ReloadHistory | None,
) -> None:
    """Read known fields without breaking the node section on unfamiliar lines."""
    indent = lines.indent
    line = lines.require(r".+")[0]
    if current is not None:
        if re.fullmatch(_REASON_HEADER, line):
            check_new(current, "standby_not_nsr_ready", line)
            _parse_reasons(lines, current, indent + line.index("Reason"))
            return
        if fields(current, line, _DETAILS):
            return
        if line.startswith("Current active rmf state:") and populated(
            line.partition(":")[2].strip()
        ):
            raise ValueError(line)
        _parse_status(line, node, current)
    if history is not None:
        _parse_history(line, history)
    elif current is not None:
        history = current.get("reload_and_boot_info", ReloadHistory())
        _parse_history(line, history)
        if history:
            current["reload_and_boot_info"] = history


@register(OS.CISCO_IOSXR, "show redundancy")
class ShowRedundancyParser(
    BaseParser[ShowRedundancyResult, "ShowRedundancyResultWithNulls"]
):
    """Read redundancy state and history for each reporting node."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyResult:
        """Parse each node independently, including systems without a partner."""
        return ShowRedundancyResult(nodes=parse_redundancy_nodes(output))


def parse_redundancy_nodes(
    output: str, history: ReloadHistory | None = None
) -> dict[str, RedundancyNode]:
    """Return each reporting node's role, partner, readiness, and history."""
    nodes: dict[str, RedundancyNode] = {}
    lines = Lines(output)
    current: RedundancyNode | None = None
    node = ""
    section = None
    while lines.line:
        line = lines.line
        if match := lines.take(_SECTION.pattern):
            if section:
                raise ValueError(line)
            section = match[1]
            current = None
        elif match := lines.take(_NODE.pattern):
            node = match["node"]
            if section and section != node:
                raise ValueError(line)
            section = None
            check_new(nodes, node, line)
            current = RedundancyNode(role=match["role"])
            nodes[node] = current
        else:
            _parse_line(lines, node, current, history)

    if section:
        raise ValueError(f"Missing redundancy role for node {section}")
    if not nodes:
        raise ValueError("No redundancy node roles found in output")
    return nodes
