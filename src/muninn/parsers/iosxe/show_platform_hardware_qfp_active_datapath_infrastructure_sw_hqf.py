"""Parse IOS-XE QFP datapath HQF statistics."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._qfp_datapath import count_fields, read_counts, read_row
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_datapath_infrastructure_sw_hqf import (  # noqa: E501
        ShowQfpDatapathSwHqfResultWithNulls,
    )


HqfId = Annotated[str, SchemaDoc("HQF index.")]


class IpcStats(TypedDict, total=False):
    """IPC send and congestion counts."""

    send: int
    fc: int
    congested_count: int


class TrafficStats(TypedDict, total=False):
    """High and low priority traffic and congestion counts."""

    send_hi: int
    send_lo: int
    fc_hi: int
    fc_lo: int
    fc_full_hi: int
    fc_full_lo: int
    cong_hi: int
    cong_lo: int


class MpscStats(TypedDict, total=False):
    """MPSC queue statistics."""

    count: int
    enq: int
    enq_spin: int
    enq_post: int
    enq_flush: int
    sig_cnt: int
    enq_cancel: int
    deq: int
    deq_wait: int
    deq_fail: int
    deq_cancel: int
    deq_wait_timeout: int


class HqfStats(TypedDict, total=False):
    """IPC, recycle, packet send, gather, and MPSC statistics."""

    ipc: Required[IpcStats]
    recycle: TrafficStats
    pkt: TrafficStats
    aggr_send_stats: int
    aggr_send_lo_state: int
    aggr_send_hi_stats: int
    max_tx_burst_sz_hi: int
    max_tx_burst_sz_lo: int
    gather_failed_to_alloc_b4q: int
    ticks: int
    max_ticks_accumulated: int
    mpsc_stats: MpscStats


class ShowQfpDatapathSwHqfResult(TypedDict):
    """HQF statistics by index."""

    hqfs: dict[HqfId, HqfStats]


def _traffic(rows: deque[str], prefix: str, label: str) -> TrafficStats:
    send = read_row(rows, rf"{prefix} {label}: send hi {NUMBER} send lo {NUMBER}")
    fc = "fc" if label == "recycle" else "fc/full"
    field = fc.replace("/", "_")
    values = count_fields(send.groups(), "send_hi", "send_lo")
    values.update(
        read_counts(
            rows,
            (rf"{fc} hi {NUMBER} {fc} lo {NUMBER}", f"{field}_hi", f"{field}_lo"),
            (rf"cong hi {NUMBER} cong lo {NUMBER}", "cong_hi", "cong_lo"),
        )
    )
    return cast(TrafficStats, values)


def _mpsc(rows: deque[str], prefix: str) -> MpscStats:
    count = read_row(rows, rf"{prefix} mpsc stats: count: {NUMBER}")
    values = count_fields(count.groups(), "count")
    values.update(
        read_counts(
            rows,
            (
                rf"enq {NUMBER} enq_spin {NUMBER} enq_post {NUMBER} enq_flush {NUMBER}",
                "enq",
                "enq_spin",
                "enq_post",
                "enq_flush",
            ),
            (rf"sig_cnt:\s*{NUMBER} enq_cancel {NUMBER}", "sig_cnt", "enq_cancel"),
            (
                rf"deq {NUMBER} deq_wait {NUMBER} "
                rf"deq_fail {NUMBER} deq_cancel {NUMBER}",
                "deq",
                "deq_wait",
                "deq_fail",
                "deq_cancel",
            ),
            (rf"deq_wait_timeout {NUMBER}", "deq_wait_timeout"),
        )
    )
    return cast(MpscStats, values)


def _hqf(rows: deque[str], ipc: re.Match[str]) -> HqfStats:
    prefix = rf"HQF\[{ipc[1]}\]"
    stats = HqfStats(
        ipc=cast(
            IpcStats, count_fields(ipc.groups()[1:], "send", "fc", "congested_count")
        )
    )
    for label in ("recycle", "pkt"):
        if rows and re.match(rf"{prefix}\s+{label}:", rows[0]):
            stats[label] = _traffic(rows, prefix, label)
    values = read_counts(
        rows,
        (
            rf"{prefix} aggr send stats {NUMBER} aggr send lo state {NUMBER}",
            "aggr_send_stats",
            "aggr_send_lo_state",
        ),
        (rf"aggr send hi stats {NUMBER}", "aggr_send_hi_stats"),
        (
            rf"max_tx_burst_sz_hi {NUMBER} max_tx_burst_sz_lo {NUMBER}",
            "max_tx_burst_sz_hi",
            "max_tx_burst_sz_lo",
        ),
        (
            rf"{prefix} gather: failed_to_alloc_b4q {NUMBER}",
            "gather_failed_to_alloc_b4q",
        ),
        (
            rf"{prefix} ticks {NUMBER}, max ticks accumulated {NUMBER}",
            "ticks",
            "max_ticks_accumulated",
        ),
    )
    if rows and re.match(rf"{prefix}\s+mpsc", rows[0]):
        stats["mpsc_stats"] = _mpsc(rows, prefix)
    return {**stats, **values}


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active datapath infrastructure sw-hqf"
)
class ShowQfpDatapathSwHqfParser(
    BaseParser[ShowQfpDatapathSwHqfResult, "ShowQfpDatapathSwHqfResultWithNulls"]
):
    """Parse QFP datapath HQF statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpDatapathSwHqfResult:
        """Read datapath HQF statistics from the CLI output."""
        rows = deque(cli_lines(output))
        read_row(rows, "Name : Pri1 Pri2 None / Inflight pkts")
        hqfs: dict[str, HqfStats] = {}
        while rows:
            ipc = read_row(
                rows,
                rf"HQF\[(\d+)\] IPC: send {NUMBER} fc {NUMBER} congested_cnt {NUMBER}",
            )
            add(hqfs, ipc[1], _hqf(rows, ipc), ipc[0])
        if not hqfs:
            raise ValueError("Missing HQF statistics")
        return {"hqfs": hqfs}
