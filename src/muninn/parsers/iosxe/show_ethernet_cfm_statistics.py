"""Parse IOS-XE 'show ethernet cfm statistics' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._timing import add, blocks, lines, present

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ethernet_cfm_statistics import (
        ShowEthernetCfmStatisticsResultWithNulls,
    )


DomainName = Annotated[str, SchemaDoc("CFM domain name.")]
MaName = Annotated[str, SchemaDoc("Maintenance association name.")]
Mpid = Annotated[str, SchemaDoc("Maintenance point ID.")]


class CcmCounters(TypedDict):
    """Continuity check messages."""

    transmitted: NotRequired[int]
    rcvd_seq_errors: NotRequired[int]


class LtrCounters(TypedDict):
    """Linktrace replies."""

    unexpected_rcvd: NotRequired[int]
    total_tx_ltr: NotRequired[int]
    total_rx_valid_ltr: NotRequired[int]
    total_rx_invalid_ltr: NotRequired[int]
    rx_invalid_relay_action: NotRequired[int]


class LtmCounters(TypedDict):
    """Linktrace messages."""

    total_tx_ltm: NotRequired[int]
    total_rx_valid_ltm: NotRequired[int]
    total_rx_invalid_ltm: NotRequired[int]


class LbrCounters(CcmCounters):
    """Loopback replies."""

    rcvd_in_order: NotRequired[int]
    rcvd_bad_msdu: NotRequired[int]
    rx_invalid_lbr: NotRequired[int]


class LbmCounters(TypedDict):
    """Loopback messages."""

    total_tx_lbm: NotRequired[int]
    total_rx_valid_lbm: NotRequired[int]
    total_rx_invalid_lbm: NotRequired[int]


class Statistics(TypedDict):
    """Counters grouped by message type for one maintenance point."""

    last_clearing_of_counters: NotRequired[str]
    ccms: NotRequired[CcmCounters]
    ltrs: NotRequired[LtrCounters]
    ltms: NotRequired[LtmCounters]
    lbrs: NotRequired[LbrCounters]
    lbms: NotRequired[LbmCounters]


class ShowEthernetCfmStatisticsResult(TypedDict):
    """Statistics by domain, maintenance association, and maintenance point."""

    brain_mac: NotRequired[str]
    domains: dict[DomainName, dict[MaName, dict[Mpid, Statistics]]]


_COUNTERS = {
    "CCMs": {"Transmitted", "Rcvd Seq Errors"},
    "LTRs": {
        "Unexpected Rcvd",
        "Total Tx LTR",
        "Total Rx Valid LTR",
        "Total Rx Invalid LTR",
        "Rx Invalid Relay Action",
    },
    "LTMs": {"Total Tx LTM", "Total Rx Valid LTM", "Total Rx Invalid LTM"},
    "LBRs": {
        "Transmitted",
        "Rcvd Seq Errors",
        "Rcvd in order",
        "Rcvd Bad MSDU",
        "Rx Invalid LBR",
    },
    "LBMs": {"Total Tx LBM", "Total Rx Valid LBM", "Total Rx Invalid LBM"},
}


def _counters(section: str, rows: list[str]) -> dict[str, int]:
    counters: dict[str, int] = {}
    labels = "|".join(_COUNTERS[section])
    for line in rows:
        for field in re.split(rf"\s+(?=(?:{labels}):)", line):
            label, sep, raw = field.partition(":")
            if not sep or label not in _COUNTERS[section]:
                raise ValueError(f"Unexpected {section} counter: {line}")
            if present(value := raw.strip()):
                if not value.isdecimal():
                    raise ValueError(f"Invalid counter: {line}")
                add(counters, label.lower().replace(" ", "_"), int(value), line)
    return counters


def _statistics(rows: list[str]) -> Statistics:
    stats: dict[str, object] = {}
    if rows and rows[0].startswith("Last clearing of counters:"):
        value = rows.pop(0).partition(":")[2].strip()
        if present(value):
            stats["last_clearing_of_counters"] = value
    for header, body in blocks(rows, r"(CCMs|LTRs|LTMs|LBRs|LBMs):"):
        if counters := _counters(header[1], body):
            add(stats, header[1].lower(), counters, header[0])
    if not stats:
        raise ValueError("Missing maintenance point statistics")
    return cast(Statistics, stats)


def _read_associations(
    associations: dict[str, dict[str, Statistics]], rows: list[str]
) -> None:
    for ma, points in blocks(rows, r"MA Name:\s*(.+)"):
        if not present(ma[1]) or not points:
            raise ValueError(f"Missing MPID: {ma[0]}")
        entries = associations.setdefault(ma[1], {})
        for mp, body in blocks(points, r"MPID:\s*(\d+)"):
            add(entries, mp[1], _statistics(body), mp[0])


@register(OS.CISCO_IOSXE, "show ethernet cfm statistics")
class ShowEthernetCfmStatisticsParser(
    BaseParser[
        ShowEthernetCfmStatisticsResult, "ShowEthernetCfmStatisticsResultWithNulls"
    ]
):
    """Parse show ethernet cfm statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowEthernetCfmStatisticsResult:
        """Read the reported ethernet cfm statistics data."""
        rows = lines(output, cls.command)
        result = ShowEthernetCfmStatisticsResult(domains={})
        if rows and rows[0].startswith("BRAIN MAC:"):
            mac = rows.pop(0).partition(":")[2].strip()
            if present(mac):
                result["brain_mac"] = mac
        for domain, body in blocks(rows, r"DomainName:\s*(.+)"):
            if not present(domain[1]) or not body:
                raise ValueError(f"Missing maintenance associations: {domain[0]}")
            _read_associations(result["domains"].setdefault(domain[1], {}), body)
        if not result["domains"]:
            raise ValueError("Missing CFM statistics")
        return result
