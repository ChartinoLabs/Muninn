"""Parse IOS-XE FED IPv4 routing statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fed_access import fed_lines, table_rows
from ._fields import counter_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ip_route_summary import (
        ShowFedIpRouteSummaryResultWithNulls,
    )

Device = Annotated[str, SchemaDoc("Hardware device number.")]
Counter = Annotated[str, SchemaDoc("Platform update or statistics counter label.")]


class Hardware(TypedDict, total=False):
    """IPv4 FIB hardware entry counts."""

    lpm_entries: int
    em_entries: int


class Updates(TypedDict):
    """Platform counters by update outcome."""

    successful: NotRequired[dict[Counter, int]]
    failed: NotRequired[dict[Counter, int]]


class ShowFedIpRouteSummaryResult(TypedDict):
    """IPv4 FIB totals and update statistics by subsystem."""

    fib_sw_entries: NotRequired[int]
    hardware: dict[Device, Hardware]
    routes: Updates
    ecr: NotRequired[Updates]
    adjacency: NotRequired[Updates]
    misc_adj_stats: NotRequired[dict[Counter, int]]
    l3_ac_port: NotRequired[Updates]


def _updates(lines: Lines, prefix: str) -> Updates:
    updates = Updates()
    for heading, key in (("Successful", "successful"), ("Failed", "failed")):
        if lines.take(f"{heading} Platform updates:"):
            counters = lines.counts(rf"({prefix}[^:]+):\s*")
            if not counters:
                raise ValueError(f"Missing update counters before: {lines.next_line}")
            updates[key] = counters
    if not updates:
        raise ValueError(f"Missing platform updates before: {lines.next_line}")
    return updates


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) ip route summary",
    doc_template="show platform software fed <mode> ip route summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip route summary",
    doc_template="show platform software fed switch <switch> ip route summary",
)
class ShowFedIpRouteSummaryParser(
    BaseParser[ShowFedIpRouteSummaryResult, "ShowFedIpRouteSummaryResultWithNulls"]
):
    """Parse FED IPv4 routing statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedIpRouteSummaryResult:
        """Read IPv4 routing statistics."""
        lines = fed_lines(output)
        sw = lines.expect(rf"Total number of v4 fib sw entries = ({NUMBER})")
        hardware: dict[str, Hardware] = {}
        seen: set[tuple[str, str]] = set()
        for row in table_rows(
            lines,
            r"Total number of v4 fib (LPM|EM) hw entries "
            rf"for device:(\d+) = ({NUMBER})",
        ):
            key = (row[2], row[1])
            if key in seen:
                raise ValueError(f"Duplicate FIB count: {row[0]}")
            seen.add(key)
            counts = hardware.setdefault(row[2], Hardware())
            if (value := counter_value(row[3], row[0])) is not None:
                counts["lpm_entries" if row[1] == "LPM" else "em_entries"] = value
        result = ShowFedIpRouteSummaryResult(
            hardware=hardware, routes=_updates(lines, "(?:ipv4route |l3 control )")
        )
        if sw[1].isdecimal():
            result["fib_sw_entries"] = int(sw[1])
        if lines.take("ECR SUMMARY"):
            result["ecr"] = _updates(lines, "ipv4 ecr ")
        if lines.take("ADJACENCY SUMMARY"):
            result["adjacency"] = _updates(lines, "ipv4 adj ")
            if lines.take("Misc Adj Stats:"):
                result["misc_adj_stats"] = lines.counts(r"(Adj [^:]+):\s*")
        if lines.take("L3 AC PORT SUMMARY"):
            result["l3_ac_port"] = _updates(lines, "l3acport")
        lines.finish()
        return result
