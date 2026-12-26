"""Parse IOS-XE infrastructure punt statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder, number_fields
from muninn.parsers.iosxe._inspect import Protocol
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_infrastructure_punt import (
        ShowPlatformSoftwareInfrastructurePuntResultWithNulls,
    )


DropReason = Annotated[str, SchemaDoc("Punt drop statistic name.")]
PuntCause = Annotated[str, SchemaDoc("IOSXE-RP punt cause.")]
PacketSize = Annotated[str, SchemaDoc("Packet size bin, including the plus sign.")]


class LsmpiStatistics(TypedDict, total=False):
    """LSMPI interface state transitions and buffer statistics."""

    enabled: int
    disabled: int
    throttled: int
    unthrottled: int
    state: str
    input_buffers: int
    output_buffers: int
    rxdone_count: int
    txdone_count: int
    rx_no_particletype_count: int
    tx_no_particletype_count: int
    txbuf_from_shadow_count: int
    no_start_of_packet: int
    no_end_of_packet: int


class BinCounts(TypedDict, total=False):
    """Packet counts in a size range."""

    in_count: int
    out_count: int


class PacketHistogram(TypedDict):
    """Packet sizes and the reported averages."""

    bytes_per_bin: NotRequired[int]
    average_size_in: NotRequired[int]
    average_size_out: NotRequired[int]
    bins: dict[PacketSize, BinCounts]


class ShowPlatformSoftwareInfrastructurePuntResult(TypedDict):
    """Interface, drop, cause, protocol, and packet size statistics."""

    lsmpi_interface_stats: LsmpiStatistics
    punt_drop_stats: NotRequired[dict[DropReason, int]]
    punt_packet_causes: NotRequired[dict[PuntCause, int]]
    for_us_control: NotRequired[dict[AddressFamily, dict[Protocol, int]]]
    packet_histogram: NotRequired[PacketHistogram]


def _interface(lines: Lines) -> LsmpiStatistics:
    lines.expect("LSMPI interface internal stats:")
    row = lines.expect(
        rf"enabled={NUMBER}, disabled={NUMBER}, throttled={NUMBER}, "
        rf"unthrottled={NUMBER}, state is (.+)"
    )
    stats: dict[str, str | int] = {}
    labels = ("enabled", "disabled", "throttled", "unthrottled")
    for label, value in zip(labels, row.groups()[:4], strict=True):
        if value:
            stats[label] = int(value)
    if not is_placeholder(row[5]):
        stats["state"] = row[5]
    seen = set(labels) | {"state"}
    while "=" in lines.next_line:
        counter = lines.expect(rf"(.+?)\s*=\s*{NUMBER}")
        key = counter[1].lower().replace(" ", "_")
        if key not in LsmpiStatistics.__annotations__ or key in seen:
            raise ValueError(f"Unknown or duplicate interface statistic: {counter[0]}")
        seen.add(key)
        if counter[2]:
            stats[key] = int(counter[2])
    return cast(LsmpiStatistics, stats)


def _counts(lines: Lines, pattern: str, *, count_first: bool = True) -> dict[str, int]:
    counts: dict[str, int] = {}
    seen: set[str] = set()
    while row := lines.take(pattern):
        name, value = (row[2], row[1]) if count_first else (row[1], row[2])
        if name in seen:
            raise ValueError(f"Duplicate punt statistic: {row[0]}")
        seen.add(name)
        if value:
            counts[name] = int(value)
    if not seen:
        raise ValueError(f"Expected punt statistic, got: {lines.next_line}")
    return counts


def _histogram(lines: Lines) -> PacketHistogram:
    header = lines.expect(
        rf"Packet histogram\({NUMBER} bytes/bin\), avg size in {NUMBER}, out {NUMBER}:"
    )
    histogram = cast(
        PacketHistogram,
        number_fields(header, "bytes_per_bin", "average_size_in", "average_size_out"),
    )
    lines.expect(r"Pak-Size\s+In-Count\s+Out-Count")
    bins: dict[str, BinCounts] = {}
    pattern = re.compile(rf"(\d+\+):\s+{NUMBER}\s+{NUMBER}")
    while lines.rows:
        line = lines.rows.popleft()
        # The input count ends 14 characters after the bin label.
        start = line.find(":") + 1
        row = match_columns(pattern, line, [0, start, start + 14])
        counts: BinCounts = {}
        if row[2]:
            counts["in_count"] = int(row[2])
        if row[3]:
            counts["out_count"] = int(row[3])
        add(bins, row[1], counts, line)
    if not bins:
        raise ValueError("Missing packet size bins")
    histogram["bins"] = bins
    return histogram


@register(OS.CISCO_IOSXE, "show platform software infrastructure punt")
class ShowPlatformSoftwareInfrastructurePuntParser(
    BaseParser[
        ShowPlatformSoftwareInfrastructurePuntResult,
        "ShowPlatformSoftwareInfrastructurePuntResultWithNulls",
    ]
):
    """Parse infrastructure punt statistics on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareInfrastructurePuntResult:
        """Read drop counters followed by packet causes and per-family counts."""
        lines = Lines(output, "show platform software infrastructure punt")
        result = ShowPlatformSoftwareInfrastructurePuntResult(
            lsmpi_interface_stats=_interface(lines)
        )
        if lines.take("Punt drop stats:"):
            result["punt_drop_stats"] = _counts(
                lines, rf"(.+?)\s+{NUMBER}", count_first=False
            )
        if lines.take("IOSXE-RP Punt packet causes:"):
            result["punt_packet_causes"] = _counts(lines, rf"{NUMBER}\s+(.+)\s+packets")
        while header := lines.take(r"FOR_US Control (\S+) protcol stats:"):
            protocols = _counts(lines, rf"{NUMBER}\s+(.+)\s+packets")
            add(
                result.setdefault("for_us_control", {}), header[1], protocols, header[0]
            )
        if lines.rows:
            result["packet_histogram"] = _histogram(lines)
        return result
