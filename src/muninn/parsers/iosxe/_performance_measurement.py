"""Shared sections of IOS-XE performance measurement reports."""

import re
from collections.abc import Mapping
from typing import Annotated, NotRequired, TypedDict, cast

from muninn.schema import SchemaDoc

from ._mpls import NUMBER, PLACEHOLDER, MplsLines, has_value
from ._segment_routing import columns

SessionId = Annotated[str, SchemaDoc("Performance measurement session ID.")]


def pm_lines(output: str) -> MplsLines:
    """Read the optional performance measurement command echo."""
    lines = MplsLines(output)
    lines.accept(r"(?i)(?:\S+[#>]\s*)?sh(?:ow)? performance-measurement .+")
    return lines


def read_fields(
    lines: MplsLines,
    entry: Mapping[str, object],
    *,
    counters: Mapping[str, str] | None = None,
    text: Mapping[str, str] | None = None,
) -> None:
    """Read consecutive labeled fields, stopping at the next section."""
    target = cast(dict[str, object], entry)
    seen: set[str] = set()
    counters = counters or {}
    fields = {**counters, **(text or {})}
    while lines.line:
        label, separator, value = lines.line.partition(":")
        label = " ".join(label.split())
        if not separator or label not in fields:
            break
        field = fields[label]
        if field in seen or field in target:
            raise ValueError(f"Duplicate field: {lines.line}")
        seen.add(field)
        # The Active row has two colons.
        if label == "Active":
            value = value.strip().removeprefix(":")
        value = value.strip()
        row = lines.take(r".+")
        if not has_value(value) or (
            field == "profile_name" and value.lower() == "not configured"
        ):
            continue
        if label in counters and not value.isdecimal():
            raise ValueError(f"Invalid counter: {row[0]}")
        target[field] = int(value) if label in counters else value


class LastError(TypedDict):
    """Last error message, timestamp, and optional session."""

    message: str
    timestamp: str
    session_id: NotRequired[int]


def last_error(lines: MplsLines) -> LastError:
    """Read a last error after its heading."""
    error = LastError(
        message=lines.take(r"(.+)")[1], timestamp=lines.take(r"Timestamp:\s+(.+)")[1]
    )
    read_fields(lines, error, counters={"Session ID": "session_id"})
    return error


class Delay(TypedDict, total=False):
    """Delay statistics in microseconds."""

    avg: int
    min: int
    max: int
    variance: int


class Loss(TypedDict, total=False):
    """Loss statistics and cap in percent."""

    capped_at: float
    avg: float
    min: float
    max: float
    variance: float


class Statistics(TypedDict, total=False):
    """Delay or loss statistics for an advertisement or probe."""

    delays_usec: Delay
    loss_percent: Loss


class LastAdvertisement(Statistics, total=False):
    """Most recent advertisement and its age."""

    status: str
    advertised_at: str
    seconds_ago: int
    reason: str
    anomaly: str


class NextAdvertisement(Statistics, total=False):
    """Scheduled check and aggregated measurements."""

    check_in_probes: int
    check_at: str
    interval_seconds: int
    status: str
    rolling_average_usec: int
    rolling_average_percent: float


class Sample(TypedDict):
    """One probe sample in CLI order. Timestamps have only second precision."""

    rx_timestamp: str
    measured_delay: NotRequired[int]
    measured_delay_nsec: NotRequired[int]
    last_tx: NotRequired[int]
    tx: NotRequired[int]
    last_rx: NotRequired[int]
    rx: NotRequired[int]
    col: NotRequired[int]
    loss_percent: NotRequired[float]


class Probe(Statistics, total=False):
    """One probe and its optional timing and sample data."""

    not_running_reason: str
    started_at: str
    seconds_ago: int
    packets_sent: int
    packets_received: int
    samples: list[Sample]
    next_probe_at: str
    next_probe_in_seconds: int
    next_burst_packet_in_seconds: int
    burst_completed: bool


class Liveness(TypedDict, total=False):
    """Session state, consecutive counts, and last interval loss."""

    session_creation_timestamp: str
    session_state: str
    last_state_change_timestamp: str
    consecutive_missed_count: int
    consecutive_received_count: int
    backoff: int
    unique_path_name: str
    loss_in_last_interval_percent: float
    tx: int
    rx: int


class Measurements(TypedDict, total=False):
    """Advertisement, error, probe, and liveness sections."""

    last_advertisement: LastAdvertisement
    next_advertisement: NextAdvertisement
    last_error: LastError
    last_probe: Probe
    current_probe: Probe
    liveness_detection: Liveness


_DECIMAL = rf"(?:(\d+(?:\.\d+)?)|{PLACEHOLDER})"
_DELAY = (
    rf"delays \(uSec\): avg: {NUMBER}, min: {NUMBER}, max: {NUMBER}, variance: {NUMBER}"
)
_LOSS = (
    rf"loss\(%\) \[Capped @ {_DECIMAL}%\]: avg: {_DECIMAL}, "
    rf"min: {_DECIMAL}, max: {_DECIMAL}, variance: {_DECIMAL}"
)
_TIME = r"(\d+:\d+:\d+\s+\S+\s+\d{4})"


def _statistics(lines: MplsLines, entry: Statistics, label: str) -> None:
    fields = ("avg", "min", "max", "variance")
    if row := lines.accept(label + " " + _DELAY):
        delay = {k: int(v) for k, v in zip(fields, row.groups(), strict=True) if v}
        if delay:
            entry["delays_usec"] = cast(Delay, delay)
    elif row := lines.accept(label + " " + _LOSS):
        loss = {
            k: float(v)
            for k, v in zip(("capped_at", *fields), row.groups(), strict=True)
            if v
        }
        if loss:
            entry["loss_percent"] = cast(Loss, loss)


def _last(lines: MplsLines) -> LastAdvertisement:
    if status := lines.accept("No advertisements have occured"):
        return {"status": status[0]}
    entry = LastAdvertisement()
    if row := lines.accept(rf"Advertised at: (.+) \({NUMBER} seconds ago\)"):
        if has_value(row[1]):
            entry["advertised_at"] = row[1]
        if row[2]:
            entry["seconds_ago"] = int(row[2])
    read_fields(
        lines,
        entry,
        text={"Advertised reason": "reason", "Advertised anomaly": "anomaly"},
    )
    _statistics(lines, entry, "Advertised")
    return entry


def _next(lines: MplsLines) -> NextAdvertisement:
    entry = NextAdvertisement()
    if row := lines.accept(
        rf"Check scheduled (?:in {NUMBER} more probes?|at (.+)) "
        rf"\(roughly every {NUMBER} seconds\)"
    ):
        if row[3]:
            entry["interval_seconds"] = int(row[3])
        if row[1]:
            entry["check_in_probes"] = int(row[1])
        elif has_value(row[2]):
            entry["check_at"] = row[2]
    if status := lines.accept("No probes completed"):
        entry["status"] = status[0]
        return entry
    _statistics(lines, entry, "Aggregated")
    if (row := lines.accept(rf"Rolling average \(uSec\): {NUMBER}")) and row[1]:
        entry["rolling_average_usec"] = int(row[1])
    if (row := lines.accept(rf"Rolling average \(%\): {_DECIMAL}")) and row[1]:
        entry["rolling_average_percent"] = float(row[1])
    return entry


def _loss_samples(lines: MplsLines) -> list[Sample]:
    header = lines.take(
        r"Rx Timestamp\s+Last TX\s+TX\s+Last RX\s+RX\s+Col\s+Loss\(0-100%\)"
    )
    headings = (
        header[0].replace("Rx Timestamp", "Rx_Timestamp").replace("Last ", "Last_")
    )
    samples = []
    while row := lines.accept(rf"{_TIME}(?:\s+.*)?"):
        # Treat the timestamp as one cell without moving the remaining columns.
        _, *values = columns(headings, row[1].replace(" ", "_") + row[0][row.end(1) :])
        sample = Sample(rx_timestamp=row[1])
        for key, value in zip(
            ("last_tx", "tx", "last_rx", "rx", "col"), values[:-1], strict=True
        ):
            if has_value(value):
                if not value.isdecimal():
                    raise ValueError(f"Invalid loss sample: {row[0]}")
                cast(dict[str, object], sample)[key] = int(value)
        if has_value(values[-1]):
            if not re.fullmatch(_DECIMAL, values[-1]):
                raise ValueError(f"Invalid loss sample: {row[0]}")
            sample["loss_percent"] = float(values[-1])
        samples.append(sample)
    return samples


def _samples(lines: MplsLines) -> list[Sample]:
    if lines.accept("No History"):
        return []
    header = lines.accept(r"Packet Rx Timestamp\s+Measured Delay( \(nsec\))?")
    if not header:
        return _loss_samples(lines)
    samples: list[Sample] = []
    while row := lines.accept(rf"{_TIME}(?:\s+{NUMBER})?"):
        sample = Sample(rx_timestamp=row[1])
        if row[2]:
            if header[1]:
                sample["measured_delay_nsec"] = int(row[2])
            else:
                sample["measured_delay"] = int(row[2])
        samples.append(sample)
    return samples


def _schedule(lines: MplsLines, probe: Probe) -> None:
    if row := lines.accept(rf"Next probe scheduled at (.+) \(in {NUMBER} seconds\)"):
        if has_value(row[1]):
            probe["next_probe_at"] = row[1]
        if row[2]:
            probe["next_probe_in_seconds"] = int(row[2])
    if row := lines.accept(rf"Next burst packet will be sent in {NUMBER} seconds"):
        if row[1]:
            probe["next_burst_packet_in_seconds"] = int(row[1])
    elif lines.accept("Burst completed"):
        probe["burst_completed"] = True


def _probe(lines: MplsLines) -> Probe:
    if reason := lines.accept("Not running: (.+)"):
        return {"not_running_reason": reason[1]}
    probe = Probe()
    if row := lines.accept(rf"Started at (.+) \({NUMBER} seconds ago\)"):
        if has_value(row[1]):
            probe["started_at"] = row[1]
        if row[2]:
            probe["seconds_ago"] = int(row[2])
    if packets := lines.accept(rf"Packets Sent: {NUMBER}, received: {NUMBER}"):
        if packets[1]:
            probe["packets_sent"] = int(packets[1])
        if packets[2]:
            probe["packets_received"] = int(packets[2])
    _statistics(lines, probe, "Measured")
    if lines.accept("Probe samples:"):
        probe["samples"] = _samples(lines)
    _schedule(lines, probe)
    return probe


def _liveness(lines: MplsLines) -> Liveness:
    entry = Liveness()
    read_fields(
        lines,
        entry,
        text={
            "Session Creation Timestamp": "session_creation_timestamp",
            "Session State": "session_state",
            "Last State Change Timestamp": "last_state_change_timestamp",
            "Unique Path Name": "unique_path_name",
        },
        counters={
            "Missed count [consecutive]": "consecutive_missed_count",
            "Received count [consecutive]": "consecutive_received_count",
            "Backoff": "backoff",
        },
    )
    if row := lines.accept(
        rf"Loss in Last Interval\s*:\s*{_DECIMAL} % \[TX: {NUMBER} RX: {NUMBER}\]"
    ):
        if row[1]:
            entry["loss_in_last_interval_percent"] = float(row[1])
        if row[2]:
            entry["tx"] = int(row[2])
        if row[3]:
            entry["rx"] = int(row[3])
    return entry


def measurements(lines: MplsLines, entry: Measurements) -> None:
    """Read the optional measurement sections at the current level."""
    if lines.accept("Last advertisement:") and (last := _last(lines)):
        entry["last_advertisement"] = last
    if lines.accept("Next advertisement:") and (upcoming := _next(lines)):
        entry["next_advertisement"] = upcoming
    if lines.accept("Last Error:"):
        entry["last_error"] = last_error(lines)
    if lines.accept("Last probe:") and not lines.accept(PLACEHOLDER):
        if probe := _probe(lines):
            entry["last_probe"] = probe
    if lines.accept("Current [pP]robe:") and not lines.accept(PLACEHOLDER):
        if probe := _probe(lines):
            entry["current_probe"] = probe
    if lines.accept("Liveness Detection:") and (live := _liveness(lines)):
        entry["liveness_detection"] = live
