"""Parse Junos show ospf statistics output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._ospf import NUMBER, apply_match, insert, lines, read_fields

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ospf_statistics import (
        ShowOspfStatisticsResultWithNulls,
    )


PacketType = Annotated[str, SchemaDoc("OSPF packet type.")]
Counter = Annotated[str, SchemaDoc("DBD or LSA counter label.")]
ReceiveError = Annotated[str, SchemaDoc("Receive error description.")]


class PacketCounts(TypedDict, total=False):
    """Traffic by direction and observation period."""

    total_sent: int
    total_received: int
    sent_last_5_seconds: int
    received_last_5_seconds: int


class CounterValues(TypedDict, total=False):
    """Lifetime and recent counts."""

    total: int
    last_5_seconds: int


class ShowOspfStatisticsResult(TypedDict):
    """OSPF traffic, retransmission and queue counters, and receive errors."""

    packets: dict[PacketType, PacketCounts]
    counters: NotRequired[dict[Counter, CounterValues]]
    flood_queue_depth: NotRequired[int]
    total_rexmit_entries: NotRequired[int]
    db_summaries: NotRequired[int]
    lsreq_entries: NotRequired[int]
    receive_errors: NotRequired[dict[ReceiveError, int]]


_PACKET = re.compile(
    rf"(\S+)\s+(?P<total_sent>{NUMBER})\s+(?P<total_received>{NUMBER})\s+"
    rf"(?P<sent_last_5_seconds>{NUMBER})\s+(?P<received_last_5_seconds>{NUMBER})"
)
_COUNTER = re.compile(
    rf"(.+?)\s*:\s*(?P<total>{NUMBER}), last 5 seconds\s*:\s*"
    rf"(?P<last_5_seconds>{NUMBER})"
)
_QUEUE = (
    re.compile(rf"Flood queue depth\s*:\s*(?P<flood_queue_depth>{NUMBER})"),
    re.compile(rf"Total rexmit entries\s*:\s*(?P<total_rexmit_entries>{NUMBER})"),
    re.compile(rf"db summaries\s*:\s*(?P<db_summaries>{NUMBER})"),
    re.compile(rf"lsreq entries\s*:\s*(?P<lsreq_entries>{NUMBER})"),
)


def _error(errors: dict[str, int], line: str) -> None:
    if not (match := re.fullmatch(rf"({NUMBER})\s+(.+)", line)):
        raise ValueError(f"Unexpected receive error: {line}")
    if match[1].isdecimal():
        insert(errors, match[2], int(match[1]), line)


@register(OS.JUNIPER_JUNOS, "show ospf statistics")
class ShowOspfStatisticsParser(
    BaseParser[ShowOspfStatisticsResult, "ShowOspfStatisticsResultWithNulls"]
):
    """Parse the Junos OSPF statistics report."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfStatisticsResult:
        """Read the two time windows and any receive errors."""
        result = ShowOspfStatisticsResult(packets={})
        for line in lines(output):
            if " ".join(line.split()) in {
                "Packet type Total Last 5 seconds",
                "Sent Received Sent Received",
            }:
                continue
            if line == "Receive errors:":
                result.setdefault("receive_errors", {})
            elif "receive_errors" in result:
                _error(result["receive_errors"], line)
            elif match := _PACKET.fullmatch(line):
                counts = PacketCounts()
                apply_match(counts, match, _PACKET.groupindex)
                insert(result["packets"], match[1], counts, line)
            elif match := _COUNTER.fullmatch(line):
                counter = CounterValues()
                apply_match(counter, match, _COUNTER.groupindex)
                insert(result.setdefault("counters", {}), match[1], counter, line)
            elif not read_fields(
                result,
                line,
                _QUEUE,
                {
                    "flood_queue_depth",
                    "total_rexmit_entries",
                    "db_summaries",
                    "lsreq_entries",
                },
            ):
                raise ValueError(f"Unexpected OSPF statistic: {line}")
        if not result["packets"]:
            raise ValueError("No OSPF packet statistics found")
        return result
