"""Parser for 'show isis statistics' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import check_new, fields
from muninn.parsers.cisco_iosxr._igp_lines import NUMBER, Lines, numbers
from muninn.registry import register
from muninn.schema import InterfaceName, IsisInstance, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_statistics import (
        ShowIsisStatisticsResultWithNulls,
    )

IsisLevel = Annotated[str, SchemaDoc("IS-IS level number, such as `1` or `2`.")]
PduType = Annotated[
    str, SchemaDoc("PDU type, either `hello`, `csnp`, `psnp` or `lsp`.")
]


class PduCounter(TypedDict):
    """Counters for a single PDU type (Hello, CSNP, PSNP, LSP)."""

    sent: int
    received: int
    dropped_on_input: NotRequired[int]
    dropped_by_update: NotRequired[int]


class QueueStats(TypedDict):
    """Statistics for IS-IS Update or Input queue."""

    current: NotRequired[int]
    maximum: NotRequired[int]
    high_water_mark: NotRequired[int]
    total_traffic: NotRequired[int]
    drops: NotRequired[int]


class RouteCalculationStats(TypedDict):
    """Route calculation statistics for a single address family."""

    total: NotRequired[int]
    ispf_calculations: NotRequired[int]
    full_spf: NotRequired[int]
    periodic: NotRequired[int]
    partial_route_calc: NotRequired[int]
    next_hop_calculations: NotRequired[int]


class LevelStats(TypedDict):
    """Per-level statistics for LSPs sourced and route calculations."""

    lsps_sourced_new: NotRequired[int]
    lsps_sourced_refresh: NotRequired[int]
    ipv4_unicast: NotRequired[RouteCalculationStats]
    ipv6_unicast: NotRequired[RouteCalculationStats]


class InterfaceLevelStats(TypedDict):
    """Per-level per-interface PDU counters."""

    lsp_flooding_duplicates: NotRequired[int]
    lsps_arrival_time_throttled: NotRequired[int]
    hellos_sent: NotRequired[int]
    hellos_rcvd: NotRequired[int]
    dr_elections: NotRequired[int]
    lsps_sent: NotRequired[int]
    lsps_rcvd: NotRequired[int]
    csnps_sent: NotRequired[int]
    csnps_rcvd: NotRequired[int]
    psnps_sent: NotRequired[int]
    psnps_rcvd: NotRequired[int]


class InterfaceStats(TypedDict):
    """Per-interface IS-IS statistics."""

    lsp_peak_rate_out: NotRequired[int]
    lsp_peak_rate_in: NotRequired[int]
    passive: NotRequired[bool]
    ptp_hellos_sent: NotRequired[int]
    ptp_hellos_rcvd: NotRequired[int]
    lsp_retransmissions: NotRequired[int]
    levels: NotRequired[dict[IsisLevel, InterfaceLevelStats]]


class AverageTime(TypedDict):
    """PDU time in the units printed alongside its rate."""

    seconds: NotRequired[int]
    ns: NotRequired[int]
    us: NotRequired[int]
    rate_per_second: NotRequired[int]


class IsisInstanceStatistics(TypedDict):
    """Statistics for one IS-IS instance."""

    fast_psnp_cache_hits: NotRequired[int]
    fast_psnp_cache_tries: NotRequired[int]
    fast_csnp_cache_hits: NotRequired[int]
    fast_csnp_cache_tries: NotRequired[int]
    fast_csnp_cache_updates: NotRequired[int]
    lsp_dropped: NotRequired[int]
    snp_dropped: NotRequired[int]
    average_transmit: NotRequired[dict[PduType, AverageTime]]
    average_process: NotRequired[dict[PduType, AverageTime]]
    pdu_counters: NotRequired[dict[PduType, PduCounter]]
    lsp_retransmissions: NotRequired[int]
    lsp_checksum_errors: NotRequired[int]
    update_queue: NotRequired[QueueStats]
    input_queue: NotRequired[QueueStats]
    levels: NotRequired[dict[IsisLevel, LevelStats]]
    interfaces: NotRequired[dict[InterfaceName, InterfaceStats]]


class ShowIsisStatisticsResult(TypedDict):
    """Schema for 'show isis statistics' parsed output, keyed by instance ID."""

    instances: dict[IsisInstance, IsisInstanceStatistics]


# Header: "IS-IS <instance> Packet and Event Statistics"
_INSTANCE_HEADER = re.compile(
    r"^IS-IS\s+(?P<instance>\S+)\s+Packet\s+and\s+Event\s+Statistics\s*$"
)

# PDU counter row (Hello/CSNP/PSNP/LSP)
_PDU_ROW = re.compile(
    r"^\s+(?P<type>Hello|CSNP|PSNP|LSP):\s+"
    r"(?P<sent>\d+)\s+"
    r"(?P<received>\d+)\s+"
    r"(?P<dropped_input>\d+|-)\s+"
    r"(?P<dropped_update>\d+|-)\s*$"
)

# LSP Retransmissions/Checksum Errors
_LSP_RETRANSMISSIONS = re.compile(r"^\s+LSP\s+Retransmissions:\s+(?P<value>\d+)\s*$")
_LSP_CHECKSUM_ERRORS = re.compile(r"^\s+LSP\s+Checksum\s+Errors:\s+(?P<value>\d+)\s*$")

# Queue header: "  IS-IS Update Queue:  0/3455"
_QUEUE_HEADER = re.compile(
    r"^\s+IS-IS\s+(?P<queue_type>Update|Input)\s+Queue:\s+"
    r"(?P<current>\d+)/(?P<maximum>\d+)\s*$"
)

# Queue sub-fields
_HIGH_WATER_MARK = re.compile(r"^\s+High\s+Water\s+Mark:\s+(?P<value>\d+)\s*$")
_TOTAL_TRAFFIC = re.compile(r"^\s+Total\s+Traffic:\s+(?P<value>\d+)\s*$")
_DROPS = re.compile(r"^\s+(?:Total\s+)?Drops:\s+(?P<value>\d+)\s*$")
_HWM_SET = re.compile(r"^\s+HWM\s+Set:")

# Level header (global section): "  Level-2" or "  Level-1"
_GLOBAL_LEVEL_HEADER = re.compile(r"^\s{2}Level-(?P<level>[12])\s*$")

# LSPs sourced: "    LSPs sourced (new/refresh):  40/11616"
_LSPS_SOURCED = re.compile(
    r"^\s+LSPs\s+sourced\s+\(new/refresh\):\s+"
    r"(?P<new>\d+)/(?P<refresh>\d+)\s*$"
)

# Route calculation total: "      IPv4 Unicast Total:  3414"
_ROUTE_CALC_TOTAL = re.compile(
    r"^\s+(?P<af>IPv4|IPv6)\s+Unicast\s+Total:\s+(?P<value>\d+)\s*$"
)

# Full SPF: "        Full SPF Calculations:   3407"
_FULL_SPF = re.compile(r"^\s+Full\s+SPF\s+Calculations:\s+(?P<value>\d+)\s*$")

# Periodic: "          Periodic:              3385"
_PERIODIC = re.compile(r"^\s+Periodic:\s+(?P<value>\d+)\s*$")

# Partial Route Calc: "        Partial Route Calc:      5"
_PARTIAL_ROUTE = re.compile(r"^\s+Partial\s+Route\s+Calc:\s+(?P<value>\d+)\s*$")

# Next Hop Calculations: "        Next Hop Calculations:   2"
_NEXT_HOP = re.compile(r"^\s+Next\s+Hop\s+Calculations:\s+(?P<value>\d+)\s*$")

# Interface names occupy an unindented line by themselves. Exclude CLI prompts.
_INTERFACE_HEADER = re.compile(r"^(?P<interface>[^\s#>]+)\s*$")

# Passive: "  Passive"
_PASSIVE = re.compile(r"^\s+Passive\s*$")

# PTP Hellos: "  PTP Hellos (sent/rcvd):  348519/348469"
_PTP_HELLOS = re.compile(
    r"^\s+PTP\s+Hellos\s+\(sent/rcvd\):\s+"
    r"(?P<sent>\d+)/(?P<rcvd>\d+)\s*$"
)

# Interface-level LSP Retransmissions (same pattern as global; context disambiguates)
_INTF_LSP_RETRANS = _LSP_RETRANSMISSIONS

# Interface level header: "  Level-2"
_INTF_LEVEL_HEADER = re.compile(r"^\s+Level-(?P<level>[12])\s*$")

# LAN Hellos: "    Hellos (sent/rcvd):  0/0"
_LAN_HELLOS = re.compile(
    r"^\s+Hellos\s+\(sent/rcvd\):\s+(?P<sent>\d+)/(?P<rcvd>\d+)\s*$"
)

# DR Elections: "    %s DR Elections:  0"
_DR_ELECTIONS = re.compile(r"^\s+%s\s+DR\s+Elections:\s+(?P<value>\d+)\s*$")

# LSPs (sent/rcvd): "    LSPs (sent/rcvd):  0/31627"
_INTF_LSPS = re.compile(r"^\s+LSPs\s+\(sent/rcvd\):\s+(?P<sent>\d+)/(?P<rcvd>\d+)\s*$")

# CSNPs (sent/rcvd): "    CSNPs (sent/rcvd):  1/1"
_INTF_CSNPS = re.compile(
    r"^\s+CSNPs\s+\(sent/rcvd\):\s+(?P<sent>\d+)/(?P<rcvd>\d+)\s*$"
)

# PSNPs (sent/rcvd): "    PSNPs (sent/rcvd):  31471/0"
_INTF_PSNPS = re.compile(
    r"^\s+PSNPs\s+\(sent/rcvd\):\s+(?P<sent>\d+)/(?P<rcvd>\d+)\s*$"
)


def _parse_pdu_row(match: re.Match[str]) -> tuple[str, PduCounter]:
    """Extract a PDU counter entry from a regex match."""
    pdu_type = match.group("type").lower()
    counter: PduCounter = {
        "sent": int(match.group("sent")),
        "received": int(match.group("received")),
    }
    dropped_input = match.group("dropped_input")
    if dropped_input != "-":
        counter["dropped_on_input"] = int(dropped_input)
    dropped_update = match.group("dropped_update")
    if dropped_update != "-":
        counter["dropped_by_update"] = int(dropped_update)
    return pdu_type, counter


def _parse_queue_fields(
    lines: list[str], idx: int, queue: QueueStats
) -> tuple[QueueStats, int]:
    """Parse the sub-fields (HWM, Traffic, Drops) of a queue section."""
    while idx < len(lines):
        sub_line = lines[idx].rstrip()
        hwm = _HIGH_WATER_MARK.match(sub_line)
        if hwm:
            queue["high_water_mark"] = int(hwm.group("value"))
            idx += 1
            continue
        tt = _TOTAL_TRAFFIC.match(sub_line)
        if tt:
            queue["total_traffic"] = int(tt.group("value"))
            idx += 1
            continue
        if _HWM_SET.match(sub_line):
            idx += 1
            continue
        dr = _DROPS.match(sub_line)
        if dr:
            queue["drops"] = int(dr.group("value"))
            idx += 1
            break
        break
    return queue, idx


def _try_route_calc_field(line: str, current_calc: dict[str, int]) -> bool:
    """Try to match a route calculation sub-field. Returns True if matched."""
    for pattern, key in (
        (_FULL_SPF, "full_spf"),
        (_PERIODIC, "periodic"),
        (_PARTIAL_ROUTE, "partial_route_calc"),
        (_NEXT_HOP, "next_hop_calculations"),
    ):
        m = pattern.match(line)
        if m:
            current_calc[key] = int(m.group("value"))
            return True
    return False


def _save_af_calc(
    current_af: str | None,
    current_calc: dict[str, int],
    ipv4: RouteCalculationStats | None,
    ipv6: RouteCalculationStats | None,
) -> tuple[RouteCalculationStats | None, RouteCalculationStats | None]:
    """Save the current address-family route calcs to the right slot."""
    if current_af and current_calc:
        calc_stats = cast(RouteCalculationStats, current_calc)
        if current_af == "ipv4":
            ipv4 = calc_stats
        else:
            ipv6 = calc_stats
    return ipv4, ipv6


def _is_interface_level_boundary(line: str) -> bool:
    """Check if a line marks the end of an interface-level section."""
    return bool(
        _INTERFACE_HEADER.match(line)
        or _INTF_LEVEL_HEADER.match(line)
        or _PTP_HELLOS.match(line)
    )


def _try_intf_level_field(line: str, level_stats: InterfaceLevelStats) -> bool:
    """Try to match an interface-level PDU field. Returns True if matched."""
    m = _LAN_HELLOS.match(line)
    if m:
        level_stats["hellos_sent"] = int(m.group("sent"))
        level_stats["hellos_rcvd"] = int(m.group("rcvd"))
        return True
    m = _DR_ELECTIONS.match(line)
    if m:
        level_stats["dr_elections"] = int(m.group("value"))
        return True
    m = _INTF_LSPS.match(line)
    if m:
        level_stats["lsps_sent"] = int(m.group("sent"))
        level_stats["lsps_rcvd"] = int(m.group("rcvd"))
        return True
    m = _INTF_CSNPS.match(line)
    if m:
        level_stats["csnps_sent"] = int(m.group("sent"))
        level_stats["csnps_rcvd"] = int(m.group("rcvd"))
        return True
    m = _INTF_PSNPS.match(line)
    if m:
        level_stats["psnps_sent"] = int(m.group("sent"))
        level_stats["psnps_rcvd"] = int(m.group("rcvd"))
        return True
    return False


_CACHE_FIELDS = (
    rf"Fast PSNP cache \(hits/tries\):\s+(?P<n_fast_psnp_cache_hits>{NUMBER})/"
    rf"(?P<n_fast_psnp_cache_tries>{NUMBER})",
    rf"Fast CSNP cache \(hits/tries\):\s+(?P<n_fast_csnp_cache_hits>{NUMBER})/"
    rf"(?P<n_fast_csnp_cache_tries>{NUMBER})",
    rf"Fast CSNP cache updates:\s+(?P<n_fast_csnp_cache_updates>{NUMBER})",
    rf"LSP checksum errors received:\s+(?P<n_lsp_checksum_errors>{NUMBER})",
    rf"LSP Dropped:\s+(?P<n_lsp_dropped>{NUMBER})",
    rf"SNP Dropped:\s+(?P<n_snp_dropped>{NUMBER})",
)
_CALCULATIONS = (
    r"Total SPF calculations\s*:\s+(?P<n_total>.+)",
    rf"Full SPF calculations\s*:\s+(?P<n_full_spf>{NUMBER})",
    rf"ISPF calculations\s*:\s+(?P<n_ispf_calculations>{NUMBER})",
    rf"Next Hop Calculations\s*:\s+(?P<n_next_hop_calculations>{NUMBER})",
    rf"Partial Route Calculations\s*:\s+(?P<n_partial_route_calc>{NUMBER})",
    rf"Periodic SPF calculations\s*:\s+(?P<n_periodic>{NUMBER})",
)
_INTERFACE_FIELDS = (
    rf"PTP Hellos \(sent/rcvd\)\s*:\s+(?P<n_ptp_hellos_sent>{NUMBER})/"
    rf"(?P<n_ptp_hellos_rcvd>{NUMBER})",
    rf"LSP Retransmissions\s*:\s+(?P<n_lsp_retransmissions>{NUMBER})",
    rf"LSP Peak Rate \(out/in\)\s*:\s+(?P<n_lsp_peak_rate_out>{NUMBER})/"
    rf"(?P<n_lsp_peak_rate_in>{NUMBER})",
)
_LEVEL_FIELDS = (
    rf"Hellos \(sent/rcvd\)\s*:\s+(?P<n_hellos_sent>{NUMBER})/"
    rf"(?P<n_hellos_rcvd>{NUMBER})",
    rf"DR Elections\s*:\s+(?P<n_dr_elections>{NUMBER})",
    rf"LSPs \(sent/rcvd\)\s*:\s+(?P<n_lsps_sent>{NUMBER})/"
    rf"(?P<n_lsps_rcvd>{NUMBER})",
    rf"CSNPs \(sent/rcvd\)\s*:\s+(?P<n_csnps_sent>{NUMBER})/"
    rf"(?P<n_csnps_rcvd>{NUMBER})",
    rf"PSNPs \(sent/rcvd\)\s*:\s+(?P<n_psnps_sent>{NUMBER})/"
    rf"(?P<n_psnps_rcvd>{NUMBER})",
    rf"LSP Flooding Duplicates\s*:\s+(?P<n_lsp_flooding_duplicates>{NUMBER})",
    rf"LSPs Arrival Time Throttled\s*:\s+(?P<n_lsps_arrival_time_throttled>{NUMBER})",
)


def _averages(lines: Lines) -> dict[PduType, AverageTime]:
    averages: dict[PduType, AverageTime] = {}
    while row := lines.take(
        rf"(\S+):\s+(?:{NUMBER} s,\s+{NUMBER} ns,|{NUMBER} us)\s+{NUMBER}/s"
    ):
        name = row[1].lower()
        check_new(averages, name, row[0])
        averages[name] = cast(
            AverageTime,
            numbers(seconds=row[2], ns=row[3], us=row[4], rate_per_second=row[5]),
        )
    return averages


def _classic_level(lines: Lines) -> LevelStats:
    level: LevelStats = {}
    if sourced := lines.take(rf"LSPs sourced \(new/refresh\):\s+{NUMBER}/{NUMBER}"):
        level = cast(
            LevelStats,
            numbers(lsps_sourced_new=sourced[1], lsps_sourced_refresh=sourced[2]),
        )
    while family := lines.take(r"(IPv[46]) Unicast"):
        stats: RouteCalculationStats = {}
        while fields(stats, lines.line, _CALCULATIONS):
            lines.require(".+")
        key = family[1].lower() + "_unicast"
        check_new(level, key, family[0])
        cast(dict[str, object], level)[key] = stats
    return level


def _classic_interface(lines: Lines) -> InterfaceStats:
    stats: InterfaceStats = {}
    while fields(stats, lines.line, _INTERFACE_FIELDS):
        lines.require(".+")
    while row := lines.take(r"Level-([12]) (.+)"):
        level = stats.setdefault("levels", {}).setdefault(row[1], {})
        if not fields(level, row[2], _LEVEL_FIELDS):
            raise ValueError(row[0])
    return stats


def _classic_instance(lines: Lines) -> IsisInstanceStatistics:
    stats: IsisInstanceStatistics = {}
    while fields(stats, lines.line, _CACHE_FIELDS):
        lines.require(".+")
    queue: QueueStats = {}
    while fields(
        queue,
        lines.line,
        (
            r"UPD Max Queue size:\s+(?P<n_maximum>.+)",
            r"UPD Queue size:\s+(?P<n_current>.+)",
        ),
    ):
        lines.require(".+")
    if queue:
        stats["update_queue"] = queue
    if lines.take("Average transmit times and rates?:"):
        stats["average_transmit"] = _averages(lines)
    if lines.take("Average process times and rates?:"):
        stats["average_process"] = _averages(lines)
    while level := lines.take(r"Level-([12]):"):
        levels = stats.setdefault("levels", {})
        check_new(levels, level[1], level[0])
        levels[level[1]] = _classic_level(lines)
    while interface := lines.take(r"Interface (\S+):"):
        name = canonical_interface_name(interface[1], os=OS.CISCO_IOSXR)
        interfaces = stats.setdefault("interfaces", {})
        check_new(interfaces, name, interface[0])
        interfaces[name] = _classic_interface(lines)
    return stats


_CLASSIC_HEADER = r"IS-IS (\S+) statistics:"


def _classic_statistics(lines: Lines) -> ShowIsisStatisticsResult:
    instances: dict[str, IsisInstanceStatistics] = {}
    while lines.line:
        header = lines.require(_CLASSIC_HEADER)
        check_new(instances, header[1], header[0])
        instances[header[1]] = _classic_instance(lines)
    return {"instances": instances}


@register(OS.CISCO_IOSXR, "show isis statistics")
class ShowIsisStatisticsParser(
    BaseParser["ShowIsisStatisticsResult", "ShowIsisStatisticsResultWithNulls"]
):
    """Parser for 'show isis statistics' command on IOS-XR.

    Parses IS-IS packet and event statistics including global PDU counters,
    queue statistics, per-level route calculations, and per-interface
    hello/LSP/CSNP/PSNP counters.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ISIS,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> "ShowIsisStatisticsResult":
        """Parse 'show isis statistics' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed statistics keyed by IS-IS instance: global counters, queue
            stats, per-level route calculations and per-interface statistics.

        Raises:
            ValueError: If no IS-IS statistics header found in output.
        """
        reply = Lines(output)
        if re.fullmatch(_CLASSIC_HEADER, reply.line):
            return _classic_statistics(reply)

        sections: dict[str, list[str]] = {}
        current: list[str] | None = None
        for line in output.splitlines():
            header = _INSTANCE_HEADER.match(line.rstrip())
            if header:
                current = sections.setdefault(header.group("instance"), [])
            elif current is not None:
                current.append(line)

        if not sections:
            msg = "No IS-IS statistics header found in output"
            raise ValueError(msg)

        return {
            "instances": {
                name: cls._parse_instance(lines) for name, lines in sections.items()
            }
        }

    @classmethod
    def _parse_instance(cls, lines: list[str]) -> IsisInstanceStatistics:
        """Parse the lines that follow one instance header."""
        pdu_counters: dict[PduType, PduCounter] = {}
        lsp_retransmissions: int | None = None
        lsp_checksum_errors: int | None = None
        update_queue: QueueStats | None = None
        input_queue: QueueStats | None = None
        levels: dict[IsisLevel, LevelStats] = {}
        interfaces: dict[InterfaceName, InterfaceStats] = {}

        idx = 0
        while idx < len(lines):
            line = lines[idx].rstrip()
            if not line:
                idx += 1
                continue

            idx = cls._process_line(
                line,
                lines,
                idx,
                pdu_counters,
                lsp_retransmissions_out := [lsp_retransmissions],
                lsp_checksum_errors_out := [lsp_checksum_errors],
                update_queue_out := [update_queue],
                input_queue_out := [input_queue],
                levels,
                interfaces,
            )
            lsp_retransmissions = lsp_retransmissions_out[0]
            lsp_checksum_errors = lsp_checksum_errors_out[0]
            update_queue = update_queue_out[0]
            input_queue = input_queue_out[0]

        result: IsisInstanceStatistics = {}
        if pdu_counters or any(line.strip().startswith("Total PDUs") for line in lines):
            result["pdu_counters"] = pdu_counters
        if lsp_retransmissions is not None:
            result["lsp_retransmissions"] = lsp_retransmissions
        if lsp_checksum_errors is not None:
            result["lsp_checksum_errors"] = lsp_checksum_errors
        if update_queue is not None:
            result["update_queue"] = update_queue
        if input_queue is not None:
            result["input_queue"] = input_queue
        if levels:
            result["levels"] = levels
        if interfaces:
            result["interfaces"] = interfaces
        return result

    @classmethod
    def _process_line(  # noqa: PLR0913
        cls,
        line: str,
        lines: list[str],
        idx: int,
        pdu_counters: dict[PduType, PduCounter],
        lsp_retrans_out: list[int | None],
        lsp_chksum_out: list[int | None],
        update_q_out: list[QueueStats | None],
        input_q_out: list[QueueStats | None],
        levels: dict[IsisLevel, LevelStats],
        interfaces: dict[InterfaceName, InterfaceStats],
    ) -> int:
        """Process a single non-empty line. Returns the next idx."""
        result = cls._try_global_counters(
            line,
            lines,
            idx,
            pdu_counters,
            lsp_retrans_out,
            lsp_chksum_out,
            update_q_out,
            input_q_out,
            interfaces,
        )
        if result is not None:
            return result

        return cls._try_section_start(line, lines, idx, levels, interfaces)

    @classmethod
    def _try_global_counters(  # noqa: PLR0913
        cls,
        line: str,
        lines: list[str],
        idx: int,
        pdu_counters: dict[PduType, PduCounter],
        lsp_retrans_out: list[int | None],
        lsp_chksum_out: list[int | None],
        update_q_out: list[QueueStats | None],
        input_q_out: list[QueueStats | None],
        interfaces: dict[InterfaceName, InterfaceStats],
    ) -> int | None:
        """Try to match global counter lines. Returns next idx or None."""
        m = _PDU_ROW.match(line)
        if m:
            pdu_type, counter = _parse_pdu_row(m)
            pdu_counters[pdu_type] = counter
            return idx + 1

        if lsp_retrans_out[0] is None and not interfaces:
            m = _LSP_RETRANSMISSIONS.match(line)
            if m:
                lsp_retrans_out[0] = int(m.group("value"))
                return idx + 1

        m = _LSP_CHECKSUM_ERRORS.match(line)
        if m:
            lsp_chksum_out[0] = int(m.group("value"))
            return idx + 1

        m = _QUEUE_HEADER.match(line)
        if m:
            return cls._handle_queue(m, lines, idx, update_q_out, input_q_out)

        return None

    @classmethod
    def _try_section_start(
        cls,
        line: str,
        lines: list[str],
        idx: int,
        levels: dict[IsisLevel, LevelStats],
        interfaces: dict[InterfaceName, InterfaceStats],
    ) -> int:
        """Try to match a level or interface section start. Returns next idx."""
        m = _GLOBAL_LEVEL_HEADER.match(line)
        if m and not interfaces:
            level_id = m.group("level")
            level_stats, new_idx = cls._parse_level_section(lines, idx + 1)
            levels[level_id] = level_stats
            return new_idx

        m = _INTERFACE_HEADER.match(line)
        if m:
            intf_name = canonical_interface_name(
                m.group("interface"), os=OS.CISCO_IOSXR
            )
            intf_stats, new_idx = cls._parse_interface_section(lines, idx + 1)
            interfaces[intf_name] = intf_stats
            return new_idx

        return idx + 1

    @classmethod
    def _handle_queue(
        cls,
        match: re.Match[str],
        lines: list[str],
        idx: int,
        update_q_out: list[QueueStats | None],
        input_q_out: list[QueueStats | None],
    ) -> int:
        """Parse a queue header and its sub-fields."""
        queue_type = match.group("queue_type").lower()
        queue, new_idx = _parse_queue_fields(
            lines,
            idx + 1,
            QueueStats(
                current=int(match.group("current")), maximum=int(match.group("maximum"))
            ),
        )
        if queue_type == "update":
            update_q_out[0] = queue
        else:
            input_q_out[0] = queue
        return new_idx

    @classmethod
    def _parse_level_section(cls, lines: list[str], idx: int) -> tuple[LevelStats, int]:
        """Parse a global Level-N section with route calculations."""
        level_stats: LevelStats = {}
        ipv4: RouteCalculationStats | None = None
        ipv6: RouteCalculationStats | None = None
        current_af: str | None = None
        current_calc: dict[str, int] = {}

        while idx < len(lines):
            line = lines[idx].rstrip()
            if not line:
                idx += 1
                continue

            if _INTERFACE_HEADER.match(line):
                break

            m = _LSPS_SOURCED.match(line)
            if m:
                level_stats["lsps_sourced_new"] = int(m.group("new"))
                level_stats["lsps_sourced_refresh"] = int(m.group("refresh"))
                idx += 1
                continue

            m = _ROUTE_CALC_TOTAL.match(line)
            if m:
                ipv4, ipv6 = _save_af_calc(current_af, current_calc, ipv4, ipv6)
                current_af = m.group("af").lower()
                current_calc = {"total": int(m.group("value"))}
                idx += 1
                continue

            if _try_route_calc_field(line, current_calc):
                idx += 1
                continue

            if not line.startswith("    "):
                break

            idx += 1

        ipv4, ipv6 = _save_af_calc(current_af, current_calc, ipv4, ipv6)

        if ipv4 is not None:
            level_stats["ipv4_unicast"] = ipv4
        if ipv6 is not None:
            level_stats["ipv6_unicast"] = ipv6

        return level_stats, idx

    @classmethod
    def _parse_interface_section(
        cls, lines: list[str], idx: int
    ) -> tuple[InterfaceStats, int]:
        """Parse a per-interface statistics section."""
        intf_stats: InterfaceStats = {}

        while idx < len(lines):
            line = lines[idx].rstrip()
            if not line:
                idx += 1
                continue

            if _INTERFACE_HEADER.match(line):
                break

            if _PASSIVE.match(line):
                intf_stats["passive"] = True
                idx += 1
                continue

            m = _PTP_HELLOS.match(line)
            if m:
                intf_stats["ptp_hellos_sent"] = int(m.group("sent"))
                intf_stats["ptp_hellos_rcvd"] = int(m.group("rcvd"))
                idx += 1
                continue

            m = _INTF_LSP_RETRANS.match(line)
            if m and "ptp_hellos_sent" in intf_stats:
                intf_stats["lsp_retransmissions"] = int(m.group("value"))
                idx += 1
                continue

            m = _INTF_LEVEL_HEADER.match(line)
            if m:
                level_id = m.group("level")
                idx += 1
                lvl, idx = cls._parse_interface_level(lines, idx)
                if "levels" not in intf_stats:
                    intf_stats["levels"] = {}
                intf_stats["levels"][level_id] = lvl
                continue

            idx += 1

        return intf_stats, idx

    @classmethod
    def _parse_interface_level(
        cls, lines: list[str], idx: int
    ) -> tuple[InterfaceLevelStats, int]:
        """Parse per-level counters within an interface section."""
        level_stats: InterfaceLevelStats = {}
        psnps_parsed = False

        while idx < len(lines):
            line = lines[idx].rstrip()
            if not line:
                idx += 1
                continue

            if _is_interface_level_boundary(line):
                break

            if _try_intf_level_field(line, level_stats):
                idx += 1
                if _INTF_PSNPS.match(line):
                    psnps_parsed = True
                    break
                continue

            idx += 1

        if not psnps_parsed:
            pass  # Boundary detection ended the section

        return level_stats, idx
