"""Read the common policy sections of IOS-XE SR-TE reports."""

import re
from typing import Annotated, NotRequired, TypedDict

from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

from ._mpls import NUMBER, PLACEHOLDER, MplsLines, has_value
from ._segment_routing import Preference, SegmentListName, check_key

AffinityRule = Annotated[str, SchemaDoc("Affinity constraint, such as include-all.")]


class Segment(TypedDict):
    """One label in traversal order, optionally annotated with a SID."""

    label: NotRequired[int]
    type: NotRequired[str]
    address: NotRequired[str]
    remote_address: NotRequired[str]


class Path(TypedDict, total=False):
    """Activity and metrics of a dynamic path or explicit segment list."""

    state: str
    computation: str
    weight: int
    metric_types: list[str]
    accumulated_metric: int
    segments: list[Segment]


class Candidate(TypedDict, total=False):
    """Candidate paths sharing a preference."""

    owner: str
    affinity: dict[AffinityRule, list[str]]
    dynamic: Path
    explicit: dict[SegmentListName, Path]


class Autoroute(TypedDict, total=False):
    """Autoroute inclusion and metric settings."""

    include: str
    mode: str
    value: int


class Attributes(TypedDict, total=False):
    """Policy binding and autoroute attributes."""

    binding_sid: int
    allocation_mode: str
    state: str
    autoroute: Autoroute


class Policy(TypedDict):
    """Policy identity, status, candidate paths, and attributes."""

    color: NotRequired[int]
    endpoint: NotRequired[str]
    owners: NotRequired[str]
    admin_state: NotRequired[str]
    operational_state: NotRequired[str]
    duration: NotRequired[str]
    since: NotRequired[str]
    candidate_paths: NotRequired[dict[Preference, list[Candidate]]]
    attributes: NotRequired[Attributes]


_IDENTITY = rf"\(Color: {NUMBER} End-point:\s*([^)]*)\)"
_SEGMENT = (
    rf"{NUMBER}(?:\s+\[([^,]+), ({IPV4_ADDRESS}|{PLACEHOLDER})"
    rf"(?: - ({IPV4_ADDRESS}|{PLACEHOLDER}))?\])?"
)
_PATH = r"(?:Dynamic(?: \(([^)]+)\))?|Explicit: segment-list (\S+)) \(([^)]+)\)"


def _segments(lines: MplsLines) -> list[Segment]:
    segments: list[Segment] = []
    while row := lines.accept(_SEGMENT):
        segment = Segment()
        if row[1]:
            segment["label"] = int(row[1])
        if has_value(row[2]):
            segment["type"] = row[2]
        if has_value(row[3]):
            segment["address"] = row[3]
        if has_value(row[4]):
            segment["remote_address"] = row[4]
        if segment:
            segments.append(segment)
    return segments


def _path(lines: MplsLines, header: re.Match[str]) -> Path:
    path = Path()
    if has_value(header[3]):
        path["state"] = header[3]
    if has_value(header[1]):
        path["computation"] = header[1]
    weight = lines.accept(rf"Weight: {NUMBER}, Metric Type: (\S+)")
    if weight:
        if weight[1]:
            path["weight"] = int(weight[1])
        if has_value(weight[2]):
            path["metric_types"] = [weight[2]]
    metric = lines.accept(
        rf"Metric Type: ([^,]+)(?:, Path Accumulated Metric: {NUMBER})?"
    )
    if metric:
        # The CLI can report a metric type on both rows.
        if has_value(metric[1]):
            path.setdefault("metric_types", []).append(metric[1])
        if metric[2]:
            path["accumulated_metric"] = int(metric[2])
    if segments := _segments(lines):
        path["segments"] = segments
    return path


def _affinity(lines: MplsLines) -> dict[str, list[str]]:
    lines.take("Affinity:")
    rules: dict[str, list[str]] = {}
    while rule := lines.accept(r"([^\s:]+-[^\s:]+):"):
        check_key(rules, rule[1], rule[0])
        names = []
        while name := lines.accept(r"([^\s:]+)"):
            names.append(name[1])
        rules[rule[1]] = names
    return rules


def _candidates(lines: MplsLines) -> dict[str, list[Candidate]]:
    candidates: dict[str, list[Candidate]] = {}
    while pref := lines.accept(r"Preference (\d+)(?: \(([^)]+)\))?:"):
        # Some releases omit the owner, so it cannot serve as a dictionary key.
        paths = candidates.setdefault(pref[1], [])
        owner = pref[2] if has_value(pref[2]) else None
        if any(path.get("owner") == owner for path in paths):
            raise ValueError(f"Duplicate candidate: {pref[0]}")
        candidate = Candidate()
        if owner:
            candidate["owner"] = owner
        if lines.accept("Constraints:"):
            candidate["affinity"] = _affinity(lines)
        while header := lines.accept(_PATH):
            if header[2]:
                explicit = candidate.setdefault("explicit", {})
                check_key(explicit, header[2], header[0])
                explicit[header[2]] = _path(lines, header)
            else:
                check_key(candidate, "dynamic", header[0])
                candidate["dynamic"] = _path(lines, header)
        paths.append(candidate)
    return candidates


def _attributes(lines: MplsLines) -> Attributes:
    attrs = Attributes()
    if (sid := lines.accept(rf"Binding SID: {NUMBER}")) and sid[1]:
        attrs["binding_sid"] = int(sid[1])
    if (mode := lines.accept("Allocation mode: (.+)")) and has_value(mode[1]):
        attrs["allocation_mode"] = mode[1]
    if (state := lines.accept("State: (.+)")) and has_value(state[1]):
        attrs["state"] = state[1]
    if lines.accept("Autoroute:") and (auto := _autoroute(lines)):
        attrs["autoroute"] = auto
    return attrs


def _autoroute(lines: MplsLines) -> Autoroute:
    auto = Autoroute()
    if (include := lines.accept("Include (.+)")) and has_value(include[1]):
        auto["include"] = include[1]
    if metric := lines.accept(rf"Mode: ([^,]+), Value: (?:(-?\d+)|{PLACEHOLDER})"):
        if has_value(metric[1]):
            auto["mode"] = metric[1]
        if metric[2]:
            auto["value"] = int(metric[2])
    return auto


def _status(lines: MplsLines, policy: Policy) -> None:
    row = lines.take(
        r"Admin: (.+?), Operational: (.+?)(?: for (\S+)(?: \(since (.+)\))?)?"
    )
    if has_value(row[1]):
        policy["admin_state"] = row[1]
    if has_value(row[2]):
        policy["operational_state"] = row[2]
    if has_value(row[3]):
        policy["duration"] = row[3]
    if has_value(row[4]):
        policy["since"] = row[4]


def read_policy(lines: MplsLines) -> tuple[str, Policy]:
    """Read through Attributes, leaving any detail sections for the caller."""
    row = lines.take(rf"Name: (\S+)(?: {_IDENTITY})?")
    name, color, endpoint = row.groups()
    if endpoint is None:
        color, endpoint = lines.take(_IDENTITY).groups()
    policy = Policy()
    if color:
        policy["color"] = int(color)
    if has_value(endpoint):
        policy["endpoint"] = endpoint
    if (owner := lines.accept(r"Owners\s*:\s*(.+)")) and has_value(owner[1]):
        policy["owners"] = owner[1]
    if lines.accept("Status:"):
        _status(lines, policy)
    if lines.accept("Candidate-paths:"):
        policy["candidate_paths"] = _candidates(lines)
    if lines.accept("Attributes:") and (attrs := _attributes(lines)):
        policy["attributes"] = attrs
    return name, policy
