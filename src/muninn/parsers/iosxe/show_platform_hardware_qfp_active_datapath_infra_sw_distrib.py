"""Parse IOS-XE QFP datapath packet distribution."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines, counter_value, is_placeholder
from ._qfp_datapath import column_ids, counters, read_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_datapath_infra_sw_distrib import (  # noqa: E501
        ShowQfpDatapathSwDistribResultWithNulls,
    )


SourceId = Annotated[str, SchemaDoc("Receive source number.")]
PortNumber = Annotated[str, SchemaDoc("Datapath port number.")]
ProcessorId = Annotated[str, SchemaDoc("Packet processor number.")]
PpeId = Annotated[str, SchemaDoc("PPE being helped.")]


class RxCounters(TypedDict, total=False):
    """Receive counters reported for one processor on a port."""

    flushes: int
    flushed: int
    spin: int
    sw_hash: int
    coff_directed: int
    directed: int
    unknown: int
    total: int


class RxPort(TypedDict):
    """Receive port identity, classifier, and processor counters."""

    name: str
    interface: NotRequired[str]
    classifier: NotRequired[str]
    credit_err: NotRequired[int]
    processors: dict[ProcessorId, RxCounters]


class RxSource(TypedDict):
    """Port mask and statistics for a receive source."""

    name: str
    pmask: str
    ports: dict[PortNumber, RxPort]


class PortStats(TypedDict, total=False):
    """Traffic and priority at one processor port."""

    my_packets: int
    other_packets: int
    priority: int


class ProcessorStats(TypedDict):
    """Per-port traffic and the two printed totals."""

    ports: dict[PortNumber, PortStats]
    total_my_packets: NotRequired[int]
    total_other_packets: NotRequired[int]


class Processed(TypedDict):
    """Packets processed on behalf of each PPE."""

    ppes: dict[PpeId, int]
    total_packets: NotRequired[int]


class ShowQfpDatapathSwDistribResult(TypedDict):
    """RX and PP distribution tables."""

    dist_mode: str
    inactive_ppes: NotRequired[str]
    rx_stats: dict[SourceId, RxSource]
    pp_stats: dict[ProcessorId, ProcessorStats]
    processed: NotRequired[dict[ProcessorId, Processed]]


def _rx_processors(rows: deque[str]) -> dict[str, RxCounters]:
    header = read_row(
        rows,
        r"Flushes Flushed Spin (SW Hash(?: COFF Directed| Unknown)?|Directed) Total",
    )
    # The middle columns depend on the port's classifier.
    middle = (
        " ".join(header[1].split())
        .replace("SW Hash", "sw_hash")
        .replace("COFF Directed", "coff_directed")
    )
    fields = ["flushes", "flushed", "spin", *middle.lower().split(), "total"]
    ends = [
        m.end()
        for m in re.finditer(
            r"Flushes|Flushed|Spin|Hash|Directed|Unknown|Total", header[0]
        )
    ]
    processors: dict[str, RxCounters] = {}
    while rows and rows[0].lstrip().startswith("PP ") and rows[0].strip() != "PP Stats":
        row = read_row(rows, r"PP (\d+): (.+)")
        add(processors, row[1], cast(RxCounters, counters(row, fields, ends)), row[0])
    return processors


def _rx_ports(rows: deque[str]) -> dict[str, RxPort]:
    ports: dict[str, RxPort] = {}
    while rows and rows[0].lstrip().startswith("Port "):
        header = read_row(
            rows,
            r"Port (\d+) \(([^/]+)/(\S+)\): Classifier: ([^,]+), Credit Err:\s*(.*)",
        )
        port = RxPort(
            name=header[2],
            processors=_rx_processors(rows),
        )
        if not is_placeholder(header[3]):
            port["interface"] = canonical_interface_name(header[3], os=OS.CISCO_IOSXE)
        if not is_placeholder(header[4]):
            port["classifier"] = header[4]
        if (err := counter_value(header[5], header[0])) is not None:
            port["credit_err"] = err
        add(ports, header[1], port, header[0])
    return ports


def _rx_stats(rows: deque[str]) -> dict[str, RxSource]:
    read_row(rows, "RX Stats")
    sources: dict[str, RxSource] = {}
    while rows and rows[0].lstrip().startswith("Source "):
        header = read_row(rows, r"Source (\d+): name (\S+), pmask (\S+)")
        source = RxSource(name=header[2], pmask=header[3], ports=_rx_ports(rows))
        add(sources, header[1], source, header[0])
    return sources


def _processor(rows: deque[str]) -> ProcessorStats:
    header = read_row(rows, r"Port: (\d+(?: \d+)*) Total Pkts")
    ids = column_ids(header)
    ends = [m.end() for m in re.finditer(r"\d+", header[0])]
    mine = counters(
        read_row(rows, r"My Pkts (.+)"), [*ids, "total"], [*ends, header.end()]
    )
    others = counters(
        read_row(rows, r"Other Pkts (.+)"), [*ids, "total"], [*ends, header.end()]
    )
    priority = counters(read_row(rows, r"Priority: (.+)"), ids, ends)
    stats = ProcessorStats(ports={})
    for key in ids:
        port: PortStats = {}
        if key in mine:
            port["my_packets"] = mine[key]
        if key in others:
            port["other_packets"] = others[key]
        if key in priority:
            port["priority"] = priority[key]
        stats["ports"][key] = port
    if "total" in mine:
        stats["total_my_packets"] = mine["total"]
    if "total" in others:
        stats["total_other_packets"] = others["total"]
    return stats


def _processed(rows: deque[str]) -> dict[str, Processed]:
    header = read_row(rows, r"PPE Being Helped -> (\d+(?: \d+)*) Total Pkts")
    ids = column_ids(header)
    ends = [m.end() for m in re.finditer(r"\d+", header[0])]
    processors: dict[str, Processed] = {}
    while rows:
        row = read_row(rows, r"PP (\d+) Processed: (.+)")
        values = counters(row, [*ids, "total"], [*ends, header.end()])
        entry = Processed(ppes=values)
        if "total" in values:
            entry["total_packets"] = values.pop("total")
        add(processors, row[1], entry, row[0])
    return processors


@register(OS.CISCO_IOSXE, "show platform hardware qfp active datapath infra sw-distrib")
class ShowQfpDatapathSwDistribParser(
    BaseParser[
        ShowQfpDatapathSwDistribResult, "ShowQfpDatapathSwDistribResultWithNulls"
    ]
):
    """Parse QFP datapath packet distribution."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpDatapathSwDistribResult:
        """Read datapath packet distribution from the CLI output."""
        rows = deque(cli_lines(output, aligned=True))
        mode = read_row(rows, r"Dist Mode: (.+)")
        inactive = None
        if rows and rows[0].lstrip().startswith("Inactive"):
            inactive = read_row(rows, r"Inactive PPEs:\s*(.*)")
        sources = _rx_stats(rows)
        read_row(rows, "PP Stats")
        stats: dict[str, ProcessorStats] = {}
        while rows and not rows[0].lstrip().startswith("PPE Being Helped"):
            header = read_row(rows, r"PP (\d+):")
            add(stats, header[1], _processor(rows), header[0])
        result = ShowQfpDatapathSwDistribResult(
            dist_mode=mode[1],
            rx_stats=sources,
            pp_stats=stats,
        )
        if rows:
            result["processed"] = _processed(rows)
        if inactive and not is_placeholder(inactive[1]):
            result["inactive_ppes"] = inactive[1]
        return result
