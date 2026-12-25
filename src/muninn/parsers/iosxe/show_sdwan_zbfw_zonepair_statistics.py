"""Parse show sdwan zbfw zonepair-statistics on IOS-XE."""

from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._sdwan import read_field, read_properties, read_row
from ._sdwan_tables import unquote

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_zbfw_zonepair_statistics import (
        ShowSdwanZbfwZonepairStatisticsResultWithNulls,
    )


ZonePairName = Annotated[str, SchemaDoc("Zone pair name.")]
ClassName = Annotated[str, SchemaDoc("Traffic class name.")]
MatchName = Annotated[str, SchemaDoc("Traffic class match expression.")]
MatchId = Annotated[str, SchemaDoc("Number following the match expression.")]
ProtocolId = Annotated[str, SchemaDoc("Traffic class protocol entry number.")]
ApplicationName = Annotated[str, SchemaDoc("Matched application name.")]


class TrafficCounters(TypedDict):
    """Bytes and packets matched by an application or protocol."""

    byte_counters: NotRequired[int]
    pkt_counters: NotRequired[int]


class Protocol(TrafficCounters):
    """Traffic matched by a protocol."""

    protocol_name: NotRequired[str]


class ClassCounters(TypedDict):
    """Traffic and connection statistics for one class."""

    pkts_counter: NotRequired[int]
    bytes_counter: NotRequired[int]
    attempted_conn: NotRequired[int]
    current_active_conn: NotRequired[int]
    max_active_conn: NotRequired[int]
    current_halfopen_conn: NotRequired[int]
    max_halfopen_conn: NotRequired[int]
    current_terminating_conn: NotRequired[int]
    max_terminating_conn: NotRequired[int]
    time_since_last_session_create: NotRequired[int | str]


class LayerSevenClass(ClassCounters):
    """Child class and per-application statistics."""

    parent_class_name: NotRequired[str]
    child_class_action: NotRequired[str]
    applications: NotRequired[dict[ApplicationName, TrafficCounters]]


class TrafficClass(ClassCounters):
    """Policy action, match types, protocols, and child classes."""

    zonepair_name: NotRequired[str]
    class_action: NotRequired[str]
    matches: NotRequired[dict[MatchName, dict[MatchId, str]]]
    protocols: NotRequired[dict[ProtocolId, Protocol]]
    l7_policy_name: NotRequired[str]
    l7_traffic_classes: NotRequired[dict[ClassName, LayerSevenClass]]


class ZonePair(TypedDict):
    """Policy and traffic classes for a source and destination zone."""

    src_zone_name: NotRequired[str]
    dst_zone_name: NotRequired[str]
    policy_name: NotRequired[str]
    traffic_classes: NotRequired[dict[ClassName, TrafficClass]]


class ShowSdwanZbfwZonepairStatisticsResult(TypedDict):
    """Firewall statistics keyed by zone pair."""

    zone_pairs: dict[ZonePairName, ZonePair]


_COUNTERS = {key.replace("_", "-"): "number" for key in ClassCounters.__annotations__}
_COUNTERS["time-since-last-session-create"] = "number_or_text"
_TRAFFIC = {"byte-counters": "number", "pkt-counters": "number"}


def _child(rows: deque[str]) -> LayerSevenClass:
    fields = read_properties(
        rows, {**_COUNTERS, "parent-class-name": "text", "child-class-action": "text"}
    )
    child = cast(LayerSevenClass, fields)
    if "child_class_action" in child:
        child["child_class_action"] = unquote(child["child_class_action"])
    while rows and rows[0].startswith("fw-l7-tc-match-app-entry "):
        app = read_row(rows, r"fw-l7-tc-match-app-entry\s+(\S+)")
        counters = cast(TrafficCounters, read_properties(rows, _TRAFFIC))
        add(child.setdefault("applications", {}), app[1], counters, app[0])
    return child


def _traffic_class(rows: deque[str]) -> TrafficClass:
    fields = read_properties(
        rows, {**_COUNTERS, "zonepair-name": "text", "class-action": "text"}
    )
    entry = cast(TrafficClass, fields)
    if "class_action" in entry:
        entry["class_action"] = unquote(entry["class_action"])
    while rows and rows[0].startswith("fw-tc-match-entry "):
        match = read_row(rows, r'fw-tc-match-entry\s+("[^"]+"|\S+)\s+(\d+)')
        matches = entry.setdefault("matches", {}).setdefault(unquote(match[1]), {})
        add(matches, match[2], unquote(read_field(rows, "match-type", r".+")), match[0])
    while rows and rows[0].startswith("fw-tc-proto-entry "):
        proto = read_row(rows, r"fw-tc-proto-entry\s+(\d+)")
        details = read_properties(rows, {**_TRAFFIC, "protocol-name": "text"})
        add(
            entry.setdefault("protocols", {}),
            proto[1],
            cast(Protocol, details),
            proto[0],
        )
    if policy := read_properties(rows, {"l7-policy-name": "text"}):
        entry["l7_policy_name"] = str(policy["l7_policy_name"])
    while rows and rows[0].startswith("fw-l7-traffic-class-entry "):
        child = read_row(rows, r"fw-l7-traffic-class-entry\s+(\S+)")
        add(
            entry.setdefault("l7_traffic_classes", {}), child[1], _child(rows), child[0]
        )
    return entry


def _zone_pair(rows: deque[str]) -> ZonePair:
    fields = read_properties(
        rows, {"src-zone-name": "text", "dst-zone-name": "text", "policy-name": "text"}
    )
    pair = cast(ZonePair, fields)
    while rows and rows[0].startswith("fw-traffic-class-entry "):
        header = read_row(rows, r"fw-traffic-class-entry\s+(\S+)")
        add(
            pair.setdefault("traffic_classes", {}),
            header[1],
            _traffic_class(rows),
            header[0],
        )
    return pair


@register(OS.CISCO_IOSXE, "show sdwan zbfw zonepair-statistics")
class ShowSdwanZbfwZonepairStatisticsParser(
    BaseParser[
        ShowSdwanZbfwZonepairStatisticsResult,
        "ShowSdwanZbfwZonepairStatisticsResultWithNulls",
    ]
):
    """Parse show sdwan zbfw zonepair-statistics output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanZbfwZonepairStatisticsResult:
        """Read the CLI records and reject unexpected rows."""
        rows = deque(cli_lines(output))
        result = ShowSdwanZbfwZonepairStatisticsResult(zone_pairs={})
        while rows:
            header = read_row(rows, r"zbfw zonepair-statistics\s+(\S+)")
            add(result["zone_pairs"], header[1], _zone_pair(rows), header[0])
        if not result["zone_pairs"]:
            raise ValueError("Missing zone pair statistics")
        return result
