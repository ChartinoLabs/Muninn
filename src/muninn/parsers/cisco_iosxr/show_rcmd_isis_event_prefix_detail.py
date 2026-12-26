"""Parse detailed IOS-XR RCMD IS-IS prefix events."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance, NodeLocation, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._rcmd import TIME, EventId, ProgramTimes, Stage, instances, legend, program_times

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_isis_event_prefix_detail import (
        ResultWithNulls,
    )


NextHop = Annotated[str, SchemaDoc("Next-hop address.")]


class Path(TypedDict):
    """Path change at an interface and next hop."""

    flag: NotRequired[str]
    metric: NotRequired[int]
    change_type: str


class Offset(TypedDict):
    """Line card flag and offset from the trigger."""

    flag: str
    offset_ms: NotRequired[int]


class Timeline(TypedDict):
    """Offsets from the trigger by stage and line card."""

    stages_ms: dict[Stage, int]
    ip_path: NotRequired[dict[NodeLocation, Offset]]
    mpls_path: NotRequired[dict[NodeLocation, Offset]]


class Event(TypedDict):
    """Prefix event with its originating SPF run or IP-FRR event."""

    prefix: str
    metric: NotRequired[int]
    priority: str
    route_type: str
    path_type: str
    change_type: str
    spf_run: NotRequired[str]
    ip_frr_event_id: NotRequired[str]
    paths: NotRequired[dict[InterfaceName, dict[NextHop, Path]]]
    trigger_time: str
    summary: NotRequired[ProgramTimes]
    timeline: NotRequired[Timeline]


class Result(TypedDict):
    """Prefix events by instance and event ID."""

    instances: dict[IsisInstance, dict[EventId, Event]]


_PATH = (
    rf"([*^]?)\s*({INTERFACE_NAME})\s+NextHop:\s+(\S+)\s+Metric:\s+"
    rf"{NUMBER}\s+Chg-Type:\s+(\S+)"
)


def _paths(lines: Lines) -> dict[str, dict[str, Path]]:
    paths: dict[str, dict[str, Path]] = {}
    row = lines.require(r"Paths:\s+" + _PATH)
    while row:
        name = canonical_interface_name(row[2], os=OS.CISCO_IOSXR)
        hops = paths.setdefault(name, {})
        check_new(hops, row[3], row[0])
        path = hops[row[3]] = Path(change_type=row[5], **numbers(metric=row[4]))
        if row[1]:
            path["flag"] = row[1]
        row = lines.take(_PATH)
    return paths


def _timeline(lines: Lines) -> Timeline:
    lines.require(r"Details:\s+\(Offset from Trigger Time\)")
    timeline = Timeline(stages_ms={})
    while row := lines.take(rf"([^:]+):\s+{NUMBER}"):
        check_new(timeline["stages_ms"], row[1], row[0])
        if row[2].isdecimal():
            timeline["stages_ms"][row[1]] = int(row[2])
    for label, key in (("IP", "ip_path"), ("MPLS", "mpls_path")):
        if lines.take(rf"LC Details\({label} Path\):"):
            cards: dict[str, Offset] = {}
            while card := lines.take(rf"(\S+)\s+(\S+/\S+)\s+{NUMBER}"):
                check_new(cards, card[2], card[0])
                cards[card[2]] = Offset(flag=card[1], **numbers(offset_ms=card[3]))
            timeline[key] = cards
    return timeline


def _event(lines: Lines) -> Event:
    prefix = lines.require(
        rf"Prefix:\s+(\S+/\d+)\s+Metric:\s+{NUMBER}\s+Priority:\s+(\S+)"
    )
    route = lines.require(
        r"Route Type:\s+(\S+)\s+Path-Type:\s+(\S+)\s+Chg-Type:\s+(\S+)"
        rf"(?:\s+(SPF Run|IP-FRR Event ID):\s+{NUMBER})?"
    )
    paths = _paths(lines) if lines.line.startswith("Paths:") else None
    trigger = lines.require(rf"Trigger Time:\s+({TIME})")
    event = Event(
        prefix=prefix[1],
        **numbers(metric=prefix[2]),
        priority=prefix[3],
        route_type=route[1],
        path_type=route[2],
        change_type=route[3],
        trigger_time=trigger[1],
    )
    if route[5] and route[5].isdecimal():
        if route[4] == "SPF Run":
            event["spf_run"] = route[5]
        else:
            event["ip_frr_event_id"] = route[5]
    if paths:
        event["paths"] = paths
    if lines.take("Summary:") and (summary := program_times(lines)):
        event["summary"] = summary
    if lines.take("Timeline:"):
        event["timeline"] = _timeline(lines)
    return event


def _table(lines: Lines) -> dict[str, Event]:
    events: dict[str, Event] = {}
    while row := lines.take(r"Event:\s+(\d+)"):
        check_new(events, row[1], row[0])
        events[row[1]] = _event(lines)
    if not events:
        raise ValueError(lines.line or "Missing prefix events")
    return events


@register(
    OS.CISCO_IOSXR,
    r"show rcmd isis (?P<instance>[^\s|]+) event prefix "
    r"(?P<prefix>[\da-f:.]+/\d+)(?: last (?P<count>\d+))? detail",
    doc_template=(
        "show rcmd isis <instance> event prefix <prefix> [last <count>] detail"
    ),
)
class ShowRcmdIsisEventPrefixDetailParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd isis <instance> event prefix <prefix> [last <count>] detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        legend(lines, "*", "^", "Time values")
        names = instances(lines, r"ISIS process:\s+(\S+)")
        return Result(instances={name: _table(lines) for name in names})
