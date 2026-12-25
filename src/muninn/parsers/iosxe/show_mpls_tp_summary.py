"""Parse IOS-XE 'show mpls tp summary' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import number_fields
from ._mpls import NUMBER, MplsLines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_tp_summary import ShowMplsTpSummaryResultWithNulls


class Timers(TypedDict, total=False):
    """OAM and protection state coordination timers."""

    fault_oam_seconds: int
    wait_to_restore_seconds: int
    psc_fast_timer_ms: int
    psc_messages: int
    psc_slow_timer_seconds: int


class PathCounts(TypedDict, total=False):
    """Working or protection path totals."""

    total: int
    up: int
    down: int


class Endpoints(PathCounts, total=False):
    """Endpoint counts and path breakdown."""

    shut: int
    working: PathCounts
    protect: PathCounts


class Midpoints(TypedDict, total=False):
    """Midpoint counts."""

    total: int
    working: int
    protect: int


class ShowMplsTpSummaryResult(TypedDict):
    """MPLS-TP identifier, protection, and interface usage."""

    mpls_tp_id: str
    path_protection_mode: str
    psc: str
    timers: NotRequired[Timers]
    endpoints: Endpoints
    midpoints: Midpoints
    platform_max_tp_interfaces: NotRequired[int]


def _timers(lines: MplsLines) -> Timers:
    oam = lines.take(
        rf"Timers:\s+Fault OAM: {NUMBER} seconds\s+Wait-to-Restore: {NUMBER} seconds"
    )
    result = number_fields(oam, "fault_oam_seconds", "wait_to_restore_seconds")
    if fast := lines.accept(
        rf"PSC:\s+Fast-Timer: {NUMBER} milli seconds, {NUMBER} messages"
    ):
        result.update(number_fields(fast, "psc_fast_timer_ms", "psc_messages"))
    if slow := lines.accept(rf"Slow-Timer: {NUMBER} seconds"):
        result.update(number_fields(slow, "psc_slow_timer_seconds"))
    return cast(Timers, result)


_COUNTS = rf":\s+{NUMBER}\s+up:\s+{NUMBER}\s+down:\s+{NUMBER}"


def _endpoints(lines: MplsLines) -> Endpoints:
    end = lines.take("Endpoints" + _COUNTS + rf"\s+shut:\s+{NUMBER}")
    endpoints = cast(Endpoints, number_fields(end, "total", "up", "down", "shut"))
    for name in ("Working", "Protect"):
        if row := lines.accept(name + _COUNTS):
            cast(dict, endpoints)[name.lower()] = number_fields(
                row, "total", "up", "down"
            )
    return endpoints


@register(OS.CISCO_IOSXE, "show mpls tp summary")
class ShowMplsTpSummaryParser(
    BaseParser[ShowMplsTpSummaryResult, "ShowMplsTpSummaryResultWithNulls"]
):
    """Read transport profile protection settings and counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsTpSummaryResult:
        """Read transport profile protection settings and counts."""
        lines = MplsLines(output)
        identifier = lines.take(r"MPLS-TP:\s+(\S+)")[1]
        mode = lines.take(r"Path protection mode:\s+(.+)")[1]
        psc = lines.take(r"PSC:\s+(.+)")[1]
        timers = _timers(lines) if lines.line.startswith("Timers:") else None
        endpoints = _endpoints(lines)
        mid = lines.take(
            rf"Midpoints:\s+{NUMBER}\s+working:\s+{NUMBER}\s+protect:\s+{NUMBER}"
        )
        maximum = lines.take(rf"Platform max TP interfaces:\s+{NUMBER}")
        lines.finish()
        result = ShowMplsTpSummaryResult(
            mpls_tp_id=identifier,
            path_protection_mode=mode,
            psc=psc,
            endpoints=endpoints,
            midpoints=cast(
                Midpoints, number_fields(mid, "total", "working", "protect")
            ),
        )
        if timers is not None:
            result["timers"] = timers
        if maximum[1]:
            result["platform_max_tp_interfaces"] = int(maximum[1])
        return result
