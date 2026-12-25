"""Parse IOS-XE show policy-map type inspect zone-pair output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._inspect import (
    NUMBER,
    ClassMapName,
    Protocol,
    ZonePairName,
    counters,
    is_missing,
    join_class_headers,
    policy_lines,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_type_inspect_zone_pair import (
        ShowPolicyMapTypeInspectZonePairResultWithNulls,
    )


SessionGroup = Annotated[str, SchemaDoc("Session group, such as Half-open.")]
SessionId = Annotated[str, SchemaDoc("Session ID as printed, including leading zeros.")]
Criterion = Annotated[str, SchemaDoc("Match criterion with packet counters.")]


class Traffic(TypedDict):
    """Packet and byte counts."""

    packets: NotRequired[int]
    bytes: NotRequired[int]


class PacketStats(TypedDict):
    """Inspected packets by switching path."""

    process_switch: NotRequired[int]
    fast_switch: NotRequired[int]


class SessionCounts(TypedDict):
    """Session counts in each stage."""

    established: NotRequired[int]
    half_open: NotRequired[int]
    terminating: NotRequired[int]


class Session(TypedDict):
    """Endpoints, state, and activity of an inspected session."""

    initiator_address: str
    initiator_port: NotRequired[int]
    responder_address: str
    responder_port: NotRequired[int]
    protocol: NotRequired[str]
    state: NotRequired[str]
    created: NotRequired[str]
    last_heard: NotRequired[str]
    initiator_bytes_sent: NotRequired[int]
    responder_bytes_sent: NotRequired[int]


class ChildClass(TypedDict):
    """Class within an application inspection policy."""

    match_type: str
    packets: NotRequired[int]
    bytes: NotRequired[int]
    interval_seconds: NotRequired[int]
    offered_rate_bps: NotRequired[int]
    drop_rate_bps: NotRequired[int]
    match: NotRequired[list[str]]


class ClassMapEntry(TypedDict):
    """Match criteria, inspection action, and its statistics or sessions."""

    match_type: str
    match: NotRequired[list[str]]
    match_counters: NotRequired[dict[Criterion, Traffic]]
    action: NotRequired[str]
    default_action: NotRequired[bool]
    packets: NotRequired[int]
    bytes: NotRequired[int]
    packet_inspection: NotRequired[dict[Protocol, PacketStats]]
    session_creations: NotRequired[int]
    current_session_counts: NotRequired[SessionCounts]
    maxever_session_counts: NotRequired[SessionCounts]
    last_session_created: NotRequired[str]
    last_statistic_reset: NotRequired[str]
    last_session_creation_rate: NotRequired[int]
    last_half_open_session_total: NotRequired[int]
    sessions: NotRequired[dict[SessionGroup, dict[SessionId, Session]]]
    child_protocol: NotRequired[str]
    child_policy: NotRequired[str]
    child_classes: NotRequired[dict[ClassMapName, ChildClass]]


class ZonePairEntry(TypedDict):
    """Inspection service policy attached to a zone pair."""

    service_policy: NotRequired[str]
    classes: dict[ClassMapName, ClassMapEntry]


class ShowPolicyMapTypeInspectZonePairResult(TypedDict):
    """Inspection policies keyed by zone pair."""

    zone_pairs: dict[ZonePairName, ZonePairEntry]


_CLASS = r"Class-map:\s*(\S+)\s+\((\S+)\)"
_TRAFFIC = rf"({NUMBER}) packets,\s*({NUMBER}) bytes"
_MATCH = r"Match:\s*(.+)"


def _child_classes(lines: Lines) -> dict[str, ChildClass]:
    classes: dict[str, ChildClass] = {}
    while row := lines.take(_CLASS):
        if row[1] in classes:
            raise ValueError(f"Duplicate child class: {row[0]}")
        child = ChildClass(match_type=row[2])
        if counts := lines.take(_TRAFFIC):
            child.update(**counters(packets=counts[1], bytes=counts[2]))
        if rate := lines.take(
            rf"({NUMBER}) second offered rate ({NUMBER}) bps, drop rate ({NUMBER}) bps"
        ):
            child.update(
                **counters(
                    interval_seconds=rate[1],
                    offered_rate_bps=rate[2],
                    drop_rate_bps=rate[3],
                )
            )
        while match := lines.take(_MATCH):
            if not is_missing(match[1]):
                child.setdefault("match", []).append(match[1])
        classes[row[1]] = child
    if not classes:
        raise ValueError(f"Expected child class: {lines.next_line}")
    return classes


def _packet_stats(lines: Lines) -> dict[str, PacketStats]:
    protocols: dict[str, PacketStats] = {}
    while row := lines.take(rf"(\S+) packets:\s*\[({NUMBER}):({NUMBER})\]"):
        if row[1] in protocols:
            raise ValueError(f"Duplicate packet statistics: {row[0]}")
        protocols[row[1]] = PacketStats(
            **counters(process_switch=row[2], fast_switch=row[3])
        )
    if not protocols:
        raise ValueError(f"Expected packet statistics: {lines.next_line}")
    return protocols


def _statistics(lines: Lines, entry: ClassMapEntry) -> None:
    if lines.take(r"Packet inspection statistics \[process switch:fast switch\]"):
        entry["packet_inspection"] = _packet_stats(lines)
    creations = lines.number(
        r"Session creations since subsystem startup or last reset (.+)"
    )
    if creations is not None:
        entry["session_creations"] = creations
    counts = (
        r" session counts \(estab/half-open/terminating\) "
        rf"\[({NUMBER}):({NUMBER}):({NUMBER})\]"
    )
    if row := lines.take("Current" + counts):
        entry["current_session_counts"] = SessionCounts(
            **counters(established=row[1], half_open=row[2], terminating=row[3])
        )
    if row := lines.take("Maxever" + counts):
        entry["maxever_session_counts"] = SessionCounts(
            **counters(established=row[1], half_open=row[2], terminating=row[3])
        )
    if created := lines.value(r"Last session created (.+)"):
        entry["last_session_created"] = created
    if reset := lines.value(r"Last statistic reset (.+)"):
        entry["last_statistic_reset"] = reset
    if (rate := lines.number(r"Last session creation rate (.+)")) is not None:
        entry["last_session_creation_rate"] = rate
    if (total := lines.number(r"Last half-open session total (.+)")) is not None:
        entry["last_half_open_session_total"] = total


def _sessions(lines: Lines) -> dict[str, Session]:
    sessions: dict[str, Session] = {}
    ipv4 = rf"\((\S+):({NUMBER})\)"
    ipv6 = rf"\[([\da-fA-F:]+)\]:({NUMBER})"
    while (row := lines.take(rf"Session ID (\S+) {ipv4}=>{ipv4} (\S+) (.+)")) or (
        row := lines.take(rf"Session ID (\S+) {ipv6}=>{ipv6} (\S+) (.+)")
    ):
        if row[1] in sessions:
            raise ValueError(f"Duplicate session: {row[0]}")
        session = Session(
            initiator_address=row[2],
            responder_address=row[4],
            **counters(initiator_port=row[3], responder_port=row[5]),
        )
        if not is_missing(row[6]):
            session["protocol"] = row[6]
        if not is_missing(row[7]):
            session["state"] = row[7]
        if times := lines.take(r"Created (.+), Last heard (.+)"):
            if not is_missing(times[1]):
                session["created"] = times[1]
            if not is_missing(times[2]):
                session["last_heard"] = times[2]
        if sent := lines.take(
            rf"Bytes sent \(initiator:responder\) \[({NUMBER}):({NUMBER})\]"
        ):
            session.update(
                **counters(initiator_bytes_sent=sent[1], responder_bytes_sent=sent[2])
            )
        sessions[row[1]] = session
    if not sessions:
        raise ValueError(f"Expected session: {lines.next_line}")
    return sessions


def _criteria(lines: Lines, entry: ClassMapEntry) -> None:
    while match := lines.take(_MATCH):
        if is_missing(match[1]):
            if re.fullmatch(_TRAFFIC, lines.next_line):
                raise ValueError(f"Missing criterion for counters: {match[0]}")
            continue
        entry.setdefault("match", []).append(match[1])
        if counts := lines.take(_TRAFFIC):
            by_match = entry.setdefault("match_counters", {})
            if match[1] in by_match:
                raise ValueError(f"Duplicate match counters: {match[0]}")
            by_match[match[1]] = Traffic(**counters(packets=counts[1], bytes=counts[2]))


def _class_body(lines: Lines, match_type: str) -> ClassMapEntry:
    entry = ClassMapEntry(match_type=match_type)
    _criteria(lines, entry)
    if action := lines.take(r"(not set|[^\s:]+)( \(default action\))?"):
        if not is_missing(action[1]):
            entry["action"] = action[1]
        if action[2]:
            entry["default_action"] = True
    if counts := lines.take(_TRAFFIC):
        entry.update(**counters(packets=counts[1], bytes=counts[2]))
    _statistics(lines, entry)
    while group := lines.take(r"(\S+) Sessions"):
        groups = entry.setdefault("sessions", {})
        if group[1] in groups:
            raise ValueError(f"Duplicate session group: {group[0]}")
        groups[group[1]] = _sessions(lines)
    if child := lines.take(r"Service-policy inspect (\S+)\s*:\s*(\S+)"):
        entry["child_protocol"], entry["child_policy"] = child[1], child[2]
        entry["child_classes"] = _child_classes(lines)
    lines.finish()
    return entry


def _pair(block: str) -> ZonePairEntry:
    # Child policies have their own indented class-default. Split only at
    # the indentation of the first class in this zone pair.
    block = join_class_headers(block)
    first = re.search(r"(?m)^([ \t]*)Class-map:", block)
    if not first:
        raise ValueError(f"Missing class map: {block.strip()}")
    header, *blocks = re.split(rf"(?m)(?=^{first[1]}Class-map:)", block)
    lines = Lines(header)
    policy = lines.value(r"Service-policy inspect\s*:\s*(not set|\S+)")
    lines.finish()
    classes: dict[str, ClassMapEntry] = {}
    for body in blocks:
        lines = policy_lines(body)
        row = lines.expect(_CLASS)
        if row[1] in classes:
            raise ValueError(f"Duplicate class: {row[0]}")
        classes[row[1]] = _class_body(lines, row[2])
    pair = ZonePairEntry(classes=classes)
    if policy:
        pair["service_policy"] = policy
    return pair


@register(
    OS.CISCO_IOSXE,
    r"show policy-map type inspect zone-pair (?P<zone_pair>[^\s|]+) session",
    doc_template="show policy-map type inspect zone-pair <zone-pair> session",
)
@register(OS.CISCO_IOSXE, "show policy-map type inspect zone-pair session")
@register(
    OS.CISCO_IOSXE,
    r"show policy-map type inspect zone-pair (?P<zone_pair>[^\s|]+) sessions",
    doc_template="show policy-map type inspect zone-pair <zone-pair> sessions",
)
@register(OS.CISCO_IOSXE, "show policy-map type inspect zone-pair sessions")
@register(
    OS.CISCO_IOSXE,
    r"show policy-map type inspect zone-pair (?P<zone_pair>[^\s|]+)",
    doc_template="show policy-map type inspect zone-pair <zone-pair>",
)
@register(OS.CISCO_IOSXE, "show policy-map type inspect zone-pair")
class ShowPolicyMapTypeInspectZonePairParser(
    BaseParser[
        ShowPolicyMapTypeInspectZonePairResult,
        "ShowPolicyMapTypeInspectZonePairResultWithNulls",
    ]
):
    """Parse show policy-map type inspect zone-pair."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapTypeInspectZonePairResult:
        """Read the CLI output."""
        body = command_body(
            output, r"show policy-map type inspect zone-pair(?: \S+)?(?: sessions?)?"
        )
        pairs: dict[str, ZonePairEntry] = {}
        for block in re.split(r"(?m)(?=^[ \t]*Zone-pair:)", body):
            if not block.strip():
                continue
            header, _, rest = block.partition("\n")
            row = Lines(header).expect(r"Zone-pair:\s*(\S+)")
            if row[1] in pairs:
                raise ValueError(f"Duplicate zone pair: {row[0]}")
            pairs[row[1]] = _pair(rest)
        if not pairs:
            raise ValueError("Missing zone pair")
        return {"zone_pairs": pairs}
