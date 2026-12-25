"""Parse 'show clns traffic' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import TAG, Level, check_key, lines, read_fields
from muninn.registry import register
from muninn.schema import IsisInstance
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_clns_traffic import ShowClnsTrafficResultWithNulls


class ClnsCounters(TypedDict, total=False):
    """CLNS, ESIS, tunneling, and ISO-IGRP traffic."""

    time_since_last_clear: str
    clns_esis_output: int
    clns_esis_input: int
    dropped_protocol_not_enabled: int
    local: int
    forward: int
    discards_header_syntax: int
    discards_checksum: int
    discards_lifetime: int
    discards_output_congestion: int
    discards_no_route: int
    discards_discard_route: int
    discards_destination_unreachable: int
    discards_encapsulation_failed: int
    discards_nlp_unknown: int
    discards_not_an_is: int
    options_packets: int
    options_total: int
    options_bad: int
    options_gqos: int
    options_congestion_experienced: int
    segments_segmented: int
    segments_failed: int
    broadcasts_sent: int
    broadcasts_received: int
    echo_requests_received: int
    echo_replies_received: int
    echo_requests_sent: int
    echo_replies_sent: int
    eshs_sent: int
    eshs_received: int
    ishs_sent: int
    ishs_received: int
    rds_sent: int
    rds_received: int
    qcf_sent: int
    qcf_received: int
    tunneling_ip_sent: int
    tunneling_ip_received: int
    tunneling_ipv6_sent: int
    tunneling_ipv6_received: int
    tunneling_dropped_received: int
    iso_igrp_queries_sent: int
    iso_igrp_queries_received: int
    iso_igrp_updates_sent: int
    iso_igrp_updates_received: int
    iso_igrp_router_hellos_sent: int
    iso_igrp_router_hellos_received: int
    iso_igrp_syntax_errors: int


class LevelCounters(TypedDict, total=False):
    """IS-IS traffic and calculations at one level."""

    hellos_sent: int
    hellos_received: int
    lsps_new: int
    lsps_refresh: int
    lsps_flooded_sent: int
    lsps_flooded_received: int
    csnps_sent: int
    csnps_received: int
    psnps_sent: int
    psnps_received: int
    dr_elections: int
    spf_calculations: int
    partial_route_calculations: int


class IsisCounters(TypedDict, total=False):
    """IS-IS process counters and level breakdown."""

    time_since_last_clear: str
    ptp_hellos_sent: int
    ptp_hellos_received: int
    lsp_retransmissions: int
    lsp_checksum_errors_received: int
    update_process_queue_depth: int
    update_process_queue_limit: int
    update_process_packets_dropped: int
    levels: dict[Level, LevelCounters]


class ShowClnsTrafficResult(TypedDict):
    """Global counters and IS-IS counters by tag."""

    clns: ClnsCounters
    tags: NotRequired[dict[IsisInstance, IsisCounters]]


_PAIR = r"\(sent/rcvd\): (\d+)/(\d+)"
_GLOBAL = (
    (r"CLNS:\s+Time since last clear: (.+)", "time_since_last_clear"),
    (r"CLNS & ESIS Output: (\d+), Input: (\d+)", "clns_esis_output clns_esis_input"),
    (
        r"Dropped Protocol not enabled on interface: (\d+)",
        "dropped_protocol_not_enabled",
    ),
    (r"CLNS Local: (\d+), Forward: (\d+)", "local forward"),
    (
        r"Hdr Syntax: (\d+), Checksum: (\d+), Lifetime: (\d+), Output cngstn: (\d+)",
        "discards_header_syntax discards_checksum "
        "discards_lifetime discards_output_congestion",
    ),
    (
        r"No Route: (\d+), Discard Route: (\d+), Dst "
        r"Unreachable (\d+), Encaps\. Failed: (\d+)",
        "discards_no_route discards_discard_route discards_destination_unreachable "
        "discards_encapsulation_failed",
    ),
    (
        r"NLP Unknown: (\d+), Not an IS: (\d+)",
        "discards_nlp_unknown discards_not_an_is",
    ),
    (
        r"CLNS Options: Packets (\d+), total (\d+)\s*, bad (\d+), GQOS (\d+), "
        r"cngstn exprncd (\d+)",
        "options_packets options_total options_bad "
        "options_gqos options_congestion_experienced",
    ),
    (
        r"CLNS Segments:\s+Segmented: (\d+), Failed: (\d+)",
        "segments_segmented segments_failed",
    ),
    (
        r"CLNS Broadcasts: sent: (\d+), rcvd: (\d+)",
        "broadcasts_sent broadcasts_received",
    ),
    (
        r"Echos: Rcvd (\d+) requests, (\d+) replies",
        "echo_requests_received echo_replies_received",
    ),
    (r"Sent (\d+) requests, (\d+) replies", "echo_requests_sent echo_replies_sent"),
    (
        r"ESIS\(sent/rcvd\): ESHs: (\d+)/(\d+), ISHs: "
        r"(\d+)/(\d+), RDs: (\d+)/(\d+), QCF: (\d+)/(\d+)",
        "eshs_sent eshs_received ishs_sent ishs_received "
        "rds_sent rds_received qcf_sent qcf_received",
    ),
    (
        r"Tunneling \(sent/rcvd\): IP: (\d+)/(\d+), IPv6: (\d+)/(\d+)",
        "tunneling_ip_sent tunneling_ip_received "
        "tunneling_ipv6_sent tunneling_ipv6_received",
    ),
    (r"Tunneling dropped \(rcvd\) IP/IPV6:\s+(\d+)", "tunneling_dropped_received"),
    (
        rf"ISO-IGRP: Querys {_PAIR} Updates {_PAIR}",
        "iso_igrp_queries_sent iso_igrp_queries_received "
        "iso_igrp_updates_sent iso_igrp_updates_received",
    ),
    (
        rf"ISO-IGRP: Router Hellos: {_PAIR}",
        "iso_igrp_router_hellos_sent iso_igrp_router_hellos_received",
    ),
    (r"ISO-IGRP Syntax Errors: (\d+)", "iso_igrp_syntax_errors"),
)
_PROCESS = (
    (r"Time since last clear: (.+)", "time_since_last_clear"),
    (rf"PTP Hellos\s+{_PAIR}", "ptp_hellos_sent ptp_hellos_received"),
    (r"LSP Retransmissions: (\d+)", "lsp_retransmissions"),
    (r"LSP checksum errors received: (\d+)", "lsp_checksum_errors_received"),
    (
        r"Update process queue depth: (\d+)/(\d+)",
        "update_process_queue_depth update_process_queue_limit",
    ),
    (r"Update process packets dropped: (\d+)", "update_process_packets_dropped"),
)
_LEVEL = (
    (rf"Hellos {_PAIR}", "hellos_sent hellos_received"),
    (r"LSPs sourced \(new/refresh\): (\d+)/(\d+)", "lsps_new lsps_refresh"),
    (rf"LSPs flooded {_PAIR}", "lsps_flooded_sent lsps_flooded_received"),
    (rf"CSNPs {_PAIR}", "csnps_sent csnps_received"),
    (rf"PSNPs {_PAIR}", "psnps_sent psnps_received"),
    (r"DR Elections: (\d+)", "dr_elections"),
    (r"SPF Calculations: (\d+)", "spf_calculations"),
    (r"Partial Route Calculations: (\d+)", "partial_route_calculations"),
)


def _traffic(process: IsisCounters, row: str) -> None:
    match = re.fullmatch(r"IS-IS: (?:(Level-\d+) )?(.+)", row)
    if match:
        if match[1]:
            level = process.setdefault("levels", {}).setdefault(match[1], {})
            if read_fields(level, match[2], _LEVEL):
                return
        elif read_fields(
            process, match[2], _PROCESS, strings=("time_since_last_clear",)
        ):
            return
    raise ValueError(f"Invalid IS-IS traffic: {row}")


@register(OS.CISCO_IOSXE, "show clns traffic")
class ShowClnsTrafficParser(
    BaseParser[ShowClnsTrafficResult, "ShowClnsTrafficResultWithNulls"]
):
    """Parser for 'show clns traffic'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowClnsTrafficResult:
        """Parse show clns traffic output."""
        result = ShowClnsTrafficResult(clns={})
        process = None
        for row in lines(output):
            if header := TAG.fullmatch(row):
                tags = result.setdefault("tags", {})
                check_key(tags, header[1], row)
                process = IsisCounters()
                tags[header[1]] = process
            elif process is not None:
                _traffic(process, row)
            elif row != "CLNS Discards:" and not read_fields(
                result["clns"], row, _GLOBAL, strings=("time_since_last_clear",)
            ):
                raise ValueError(f"Invalid CLNS traffic: {row}")
        if not result["clns"]:
            raise ValueError("Missing CLNS counters")
        return result
