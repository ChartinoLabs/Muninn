"""Parse IOS-XE 'show call admission statistics' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._mpls import NUMBER, PLACEHOLDER
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_call_admission_statistics import (
        ShowCallAdmissionStatisticsResultWithNulls,
    )


RejectReason = Annotated[str, SchemaDoc("Reason for call rejection.")]


class Event(TypedDict):
    """Activations and calls rejected for one reason."""

    times_of_activation: NotRequired[int]
    duration_of_activation_seconds: NotRequired[int]
    rejected_calls: NotRequired[int]


class CpuUtilization(TypedDict):
    """CPU load measure and admission limit."""

    measure: str
    current_percent: NotRequired[int]
    limit_percent: NotRequired[int]


class ShowCallAdmissionStatisticsResult(TypedDict):
    """Call admission status, totals, and detailed statistics."""

    model: str
    state: str
    duration_seconds: NotRequired[int]
    calls_rejected: NotRequired[int]
    calls_accepted: NotRequired[int]
    hardware_cac_status: str
    session_charges: NotRequired[int]
    session_limit: NotRequired[int]
    cpu_utilization: NotRequired[CpuUtilization]
    events: NotRequired[dict[RejectReason, Event]]
    dropped_fsol_packets_at_data_plane: NotRequired[int]


def _cpu(lines: Lines) -> CpuUtilization | None:
    percent = rf"(?:(\d+)%|{PLACEHOLDER}%?)"
    row = lines.take(
        rf"CPU utilization: (.+), Current actual CPU: {percent}, Limit: {percent}"
    )
    if not row:
        return None
    cpu = CpuUtilization(measure=row[1])
    if row[2]:
        cpu["current_percent"] = int(row[2])
    if row[3]:
        cpu["limit_percent"] = int(row[3])
    return cpu


def _events(lines: Lines) -> dict[str, Event]:
    lines.expect(
        r"Reject reason\s+Times of activation"
        r"\s+Duration of activation\(secs\)\s+Rejected calls"
    )
    events: dict[str, Event] = {}
    while row := lines.take(rf"(.+?):\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}"):
        event = Event()
        if row[2]:
            event["times_of_activation"] = int(row[2])
        if row[3]:
            event["duration_of_activation_seconds"] = int(row[3])
        if row[4]:
            event["rejected_calls"] = int(row[4])
        add(events, row[1], event, row[0])
    if not events:
        raise ValueError(
            f"Missing CAC events before: {lines.next_line or 'end of output'}"
        )
    return events


@register(OS.CISCO_IOSXE, "show call admission statistics detailed")
@register(OS.CISCO_IOSXE, "show call admission statistics")
class ShowCallAdmissionStatisticsParser(
    BaseParser[
        ShowCallAdmissionStatisticsResult, "ShowCallAdmissionStatisticsResultWithNulls"
    ]
):
    """Read call admission totals and optional events."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowCallAdmissionStatisticsResult:
        """Read call admission totals and optional events."""
        lines = Lines("\n".join(cli_lines(output)))
        model = lines.expect(r"CAC New Model \((.+)\) is (.+)")
        duration = lines.expect(rf"CAC statistics duration:\s+{NUMBER}\(seconds\)")
        calls = lines.expect(rf"Total calls rejected {NUMBER}, accepted {NUMBER}")
        hardware = lines.expect(r"Current hardware CAC status is:\s+(.+)")
        result = ShowCallAdmissionStatisticsResult(
            model=model[1],
            state=model[2],
            hardware_cac_status=hardware[1],
        )
        if duration[1]:
            result["duration_seconds"] = int(duration[1])
        if calls[1]:
            result["calls_rejected"] = int(calls[1])
        if calls[2]:
            result["calls_accepted"] = int(calls[2])
        if charges := lines.take(
            rf"Total call Session charges: {NUMBER}, limit {NUMBER}"
        ):
            if charges[1]:
                result["session_charges"] = int(charges[1])
            if charges[2]:
                result["session_limit"] = int(charges[2])
        if cpu := _cpu(lines):
            result["cpu_utilization"] = cpu
        if lines.take("CAC Events:"):
            result["events"] = _events(lines)
        if (
            value := lines.number(r"Total dropped FSOL packets at data plane: (.+)")
        ) is not None:
            result["dropped_fsol_packets_at_data_plane"] = value
        lines.finish()
        return result
