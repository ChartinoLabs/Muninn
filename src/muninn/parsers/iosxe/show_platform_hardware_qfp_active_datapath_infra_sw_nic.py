"""Parse IOS-XE QFP datapath NIC statistics."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines, is_placeholder
from ._qfp_datapath import count_fields, read_counts, read_row
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_datapath_infra_sw_nic import (  # noqa: E501
        ShowQfpDatapathSwNicResultWithNulls,
    )


Priority = Annotated[str, SchemaDoc("Transmit priority.")]
QueueId = Annotated[str, SchemaDoc("Transmit queue number.")]


class ReceiveStats(TypedDict, total=False):
    """Receive totals, burst measurements, and ring reads."""

    packets: int
    bytes: int
    return_count: int
    bad_length: int
    packets_per_burst: int
    cycles_per_packet: int
    ext_cycles_per_packet: int
    total_ring_read: int
    empty: int


class PriorityStats(TypedDict, total=False):
    """Transmit counts for one priority."""

    packets: int
    bytes: int
    packets_per_send: int


class TransmitStats(TypedDict, total=False):
    """Transmit traffic and any priority breakdown."""

    packets: int
    bytes: int
    priorities: dict[Priority, PriorityStats]


class SendTotals(TypedDict, total=False):
    """Send operations and buffer allocation errors."""

    packets_per_send: int
    cycles_per_packet: int
    send: int
    sendnow: int
    forced: int
    poll: int
    thd_poll: int
    blocked: int
    retries: int
    mbuf_alloc_err: int


class TxQueue(TypedDict, total=False):
    """Transmit queue occupancy."""

    full: int
    current_index: int
    hiwater: int


class Nic(TypedDict, total=False):
    """Counters for one PMD interface."""

    pmd: str
    rx: ReceiveStats
    tx: TransmitStats
    total: SendTotals
    tx_queues: dict[QueueId, TxQueue]


class ShowQfpDatapathSwNicResult(TypedDict):
    """NIC statistics by PMD device name."""

    devices: dict[InterfaceName, Nic]


def _rx(rows: deque[str]) -> ReceiveStats:
    rx = read_row(
        rows, rf"RX: pkts {NUMBER} bytes {NUMBER} return {NUMBER} badlen {NUMBER}"
    )
    values = count_fields(rx.groups(), "packets", "bytes", "return_count", "bad_length")
    values.update(
        read_counts(
            rows,
            (
                rf"pkts/burst {NUMBER} cycl/pkt {NUMBER} ext_cycl/pkt {NUMBER}",
                "packets_per_burst",
                "cycles_per_packet",
                "ext_cycles_per_packet",
            ),
            (rf"Total ring read {NUMBER}, empty {NUMBER}", "total_ring_read", "empty"),
        )
    )
    return cast(ReceiveStats, values)


def _tx(rows: deque[str]) -> TransmitStats:
    header = read_row(rows, rf"TX: pkts {NUMBER} bytes {NUMBER}")
    tx = cast(TransmitStats, count_fields(header.groups(), "packets", "bytes"))
    while rows and rows[0].startswith("pri-"):
        priority = read_row(rows, rf"pri-(\d+): pkts {NUMBER} bytes {NUMBER}")
        values = count_fields(priority.groups()[1:], "packets", "bytes")
        values.update(read_counts(rows, (rf"pkts/send {NUMBER}", "packets_per_send")))
        add(
            tx.setdefault("priorities", {}),
            priority[1],
            cast(PriorityStats, values),
            priority[0],
        )
    return tx


def _totals(rows: deque[str]) -> SendTotals:
    total = read_row(rows, rf"Total: pkts/send {NUMBER} cycl/pkt {NUMBER}")
    values = count_fields(total.groups(), "packets_per_send", "cycles_per_packet")
    values.update(
        read_counts(
            rows,
            (rf"send {NUMBER} sendnow {NUMBER}", "send", "sendnow"),
            (
                rf"forced {NUMBER} poll {NUMBER} thd_poll {NUMBER}",
                "forced",
                "poll",
                "thd_poll",
            ),
            (
                rf"blocked {NUMBER} retries {NUMBER} mbuf alloc err {NUMBER}",
                "blocked",
                "retries",
                "mbuf_alloc_err",
            ),
        )
    )
    return cast(SendTotals, values)


def _nic(header: re.Match[str], rows: deque[str]) -> Nic:
    nic: Nic = {}
    if not is_placeholder(header[1]):
        nic["pmd"] = header[1]
    if rows and rows[0].startswith("RX:"):
        nic["rx"] = _rx(rows)
    if rows and rows[0].startswith("TX:"):
        nic["tx"] = _tx(rows)
    if rows and rows[0].startswith("Total:"):
        nic["total"] = _totals(rows)
    while rows:
        row = read_row(
            rows,
            rf"TX Queue (\d+): full {NUMBER} current index {NUMBER} hiwater {NUMBER}",
        )
        queue = cast(
            TxQueue, count_fields(row.groups()[1:], "full", "current_index", "hiwater")
        )
        add(nic.setdefault("tx_queues", {}), row[1], queue, row[0])
    return nic


@register(OS.CISCO_IOSXE, "show platform hardware qfp active datapath infra sw-nic")
class ShowQfpDatapathSwNicParser(
    BaseParser[ShowQfpDatapathSwNicResult, "ShowQfpDatapathSwNicResultWithNulls"]
):
    """Parse QFP datapath NIC statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpDatapathSwNicResult:
        """Read datapath NIC statistics from the CLI output."""
        devices: dict[str, Nic] = {}
        for header, lines in blocks(cli_lines(output), r"pmd\s+(\S+)\s+device\s+(\S+)"):
            rows = deque(lines)
            name = canonical_interface_name(header[2], os=OS.CISCO_IOSXE)
            nic = _nic(header, rows)
            add(devices, name, nic, header[0])
        if not devices:
            raise ValueError("Missing PMD devices")
        return {"devices": devices}
