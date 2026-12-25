"""Parse IOS-XE show performance-measurement sr-policy."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import PLACEHOLDER, MplsLines, has_value
from ._performance_measurement import (
    Measurements,
    SessionId,
    measurements,
    pm_lines,
    read_fields,
)
from ._segment_routing import (
    PolicyName,
    Preference,
    SegmentListName,
    check_key,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_performance_measurement_sr_policy import (
        ShowPerformanceMeasurementSrPolicyResultWithNulls,
    )

Origin = Annotated[str, SchemaDoc("Candidate path protocol origin.")]
Discriminator = Annotated[str, SchemaDoc("Candidate path discriminator.")]


class AtomicPath(Measurements, total=False):
    """Atomic path and the probe session that monitors it."""

    hops: list[str]
    labels: list[int]
    outgoing_interface: str
    max_ip_mtu: int
    next_hop: str
    destination: str


class SegmentList(Measurements, total=False):
    """Measurements for a segment list and its individual paths."""

    number_of_atomic_paths: int
    atomic_paths: dict[SessionId, AtomicPath]


class Candidate(Measurements, total=False):
    """Candidate path metrics and optional segment list detail."""

    active: str
    number_of_segment_lists: int
    number_of_atomic_paths: int
    number_of_live_up_atomic_paths: int
    number_of_live_unknown_atomic_paths: int
    max_packets_per_burst: int
    max_packets_per_probe: int
    ap_min_run_per_probe: int
    round_robin_bursts: int
    round_robin_probes: int
    segment_lists: dict[SegmentListName, SegmentList]


Candidates = dict[Preference, dict[Origin, dict[Discriminator, Candidate]]]


class Policy(TypedDict, total=False):
    """Performance measurement policy by name."""

    color: int
    endpoint: str
    source: str
    profile_name: str
    policy_update_timestamp: str
    number_of_candidate_paths: int
    candidate_paths: Candidates


class ShowPerformanceMeasurementSrPolicyResult(TypedDict):
    """SR policy measurements down to individual atomic paths."""

    policies: dict[PolicyName, Policy]


def _atomic_paths(lines: MplsLines) -> dict[str, AtomicPath]:
    paths: dict[str, AtomicPath] = {}
    while lines.accept("Atomic path:"):
        entry = AtomicPath()
        if (
            row := lines.accept(rf"Hops\s*:\s*({PLACEHOLDER}|[^\s,]+(?:,\s*[^\s,]+)*)")
        ) and has_value(row[1]):
            entry["hops"] = [hop.strip() for hop in row[1].split(",")]
        if (
            row := lines.accept(rf"Labels\s*:\s*({PLACEHOLDER}|\d+(?:,\s*\d+)*)")
        ) and has_value(row[1]):
            entry["labels"] = [int(label) for label in row[1].split(",")]
        read_fields(
            lines,
            entry,
            counters={"Max IP MTU": "max_ip_mtu"},
            text={
                "Outgoing Interface": "outgoing_interface",
                "Next Hop": "next_hop",
                "Destination": "destination",
            },
        )
        if "outgoing_interface" in entry:
            entry["outgoing_interface"] = canonical_interface_name(
                entry["outgoing_interface"], os=OS.CISCO_IOSXE
            )
        sid = lines.take(r"Session ID\s*:\s*(\d+)")
        check_key(paths, sid[1], sid[0])
        measurements(lines, entry)
        paths[sid[1]] = entry
    return paths


def _segment_lists(lines: MplsLines) -> dict[str, SegmentList]:
    segments: dict[str, SegmentList] = {}
    while lines.accept("Segment-List:"):
        name = lines.take(r"Name\s*:\s*(\S+)")
        check_key(segments, name[1], name[0])
        entry = SegmentList()
        read_fields(
            lines, entry, counters={"Number of atomic paths": "number_of_atomic_paths"}
        )
        measurements(lines, entry)
        paths = _atomic_paths(lines)
        if paths or entry.get("number_of_atomic_paths") == 0:
            entry["atomic_paths"] = paths
        segments[name[1]] = entry
    return segments


def _candidate(lines: MplsLines) -> Candidate:
    entry = Candidate()
    read_fields(
        lines,
        entry,
        text={"Active": "active"},
        counters={
            "Number of segment-lists": "number_of_segment_lists",
            "Number of atomic paths": "number_of_atomic_paths",
            "Number of live UP atomic paths": "number_of_live_up_atomic_paths",
            "Number of live Unknown atomic": "number_of_live_unknown_atomic_paths",
            "Max Pkts per Burst": "max_packets_per_burst",
            "Max Pkts per Probe": "max_packets_per_probe",
            "AP Min Run per Probe": "ap_min_run_per_probe",
            "Round-robin bursts": "round_robin_bursts",
            "Round-robin probes": "round_robin_probes",
        },
    )
    measurements(lines, entry)
    segments = _segment_lists(lines)
    if segments or entry.get("number_of_segment_lists") == 0:
        entry["segment_lists"] = segments
    return entry


def _policy(lines: MplsLines) -> Policy:
    entry = Policy()
    read_fields(
        lines,
        entry,
        counters={
            "Color": "color",
            "Number of candidate-paths": "number_of_candidate_paths",
        },
        text={
            "Endpoint": "endpoint",
            "Source": "source",
            "Profile name": "profile_name",
            "Policy Update Timestamp": "policy_update_timestamp",
        },
    )
    if entry.get("number_of_candidate_paths") == 0:
        entry["candidate_paths"] = {}
    while lines.accept("Candidate-Path:"):
        pref = lines.take(r"Preference\s*:\s*(\d+)")
        origin = lines.take(r"Protocol-origin\s*:\s*(\S+)")
        disc = lines.take(r"Discriminator\s*:\s*(\d+)")
        if not has_value(origin[1]):
            raise ValueError(f"Missing protocol origin: {origin[0]}")
        origins = entry.setdefault("candidate_paths", {}).setdefault(pref[1], {})
        paths = origins.setdefault(origin[1], {})
        check_key(paths, disc[1], disc[0])
        paths[disc[1]] = _candidate(lines)
    return entry


@register(
    OS.CISCO_IOSXE, "show performance-measurement sr-policy detail private verbose"
)
@register(OS.CISCO_IOSXE, "show performance-measurement sr-policy")
class ShowPerformanceMeasurementSrPolicyParser(
    BaseParser[
        ShowPerformanceMeasurementSrPolicyResult,
        "ShowPerformanceMeasurementSrPolicyResultWithNulls",
    ]
):
    """Parse show performance-measurement sr-policy on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.TRACKING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPerformanceMeasurementSrPolicyResult:
        """Read policies, candidates, segment lists, and atomic paths."""
        lines = pm_lines(output)
        policies: dict[str, Policy] = {}
        while lines.line:
            name = lines.take(r"SR Policy name: (.+)")
            check_key(policies, name[1], name[0])
            policies[name[1]] = _policy(lines)
        if not policies:
            raise ValueError("Missing SR policy measurements")
        return {"policies": policies}
