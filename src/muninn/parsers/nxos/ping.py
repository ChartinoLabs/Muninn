"""Parse NX-OS ping replies and statistics."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag

from ._cli import insert, lines
from ._routing import MISSING, fields, row_fields
from ._tables import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.nxos.ping import PingResultWithNulls


class PingPacketData(TypedDict, total=False):
    """One ICMP reply or request timeout."""

    bytes: int
    source: str
    ttl: int
    time_ms: float
    result: str


class PingResult(TypedDict):
    """Destination, probes by ICMP sequence, and reported totals."""

    destination: str
    address: str
    source: NotRequired[str]
    data_bytes: NotRequired[int]
    packet_data: NotRequired[dict[SequenceNumber, PingPacketData]]
    packets_transmitted: NotRequired[int]
    packets_received: NotRequired[int]
    packet_loss_percent: NotRequired[float]
    rtt_min_ms: NotRequired[float]
    rtt_avg_ms: NotRequired[float]
    rtt_max_ms: NotRequired[float]


_HEADER = re.compile(
    r"PING (?P<destination>\S+) \((?P<address>\S+)\)"
    rf"(?: from (?P<source>\S+):)? (?P<data_bytes>{NUMBER}) data bytes"
)
_DECIMAL = rf"(?:\d+(?:\.\d+)?|{MISSING})"
_REPLY = re.compile(
    rf"(?P<bytes>{NUMBER}) bytes from (?P<source>\S+): icmp_seq=(\d+) "
    rf"ttl=(?P<ttl>{NUMBER}) time=(?P<time_ms>{_DECIMAL}) ms"
)
_STATS = (
    rf"(?P<packets_transmitted>{NUMBER}) packets transmitted, "
    rf"(?P<packets_received>{NUMBER}) packets received, "
    rf"(?P<packet_loss_percent>{_DECIMAL})% packet loss",
    rf"round-trip min/avg/max = (?P<rtt_min_ms>{_DECIMAL})/"
    rf"(?P<rtt_avg_ms>{_DECIMAL})/(?P<rtt_max_ms>{_DECIMAL}) ms",
)


def _packets(rows: list[str]) -> dict[str, PingPacketData]:
    packets: dict[str, PingPacketData] = {}
    for row in rows:
        if m := _REPLY.fullmatch(row):
            data = row_fields(m, bytes=int, ttl=int, time_ms=float)
            insert(packets, m[3], cast(PingPacketData, data), row)
        elif m := re.fullmatch(r"Request (\d+) (?P<result>.+)", row):
            insert(packets, m[1], cast(PingPacketData, row_fields(m)), row)
        else:
            raise ValueError(f"Invalid ping reply: {row}")
    return packets


@register(
    OS.CISCO_NXOS,
    r"ping (?P<destination>[^\s|]+)"
    r"(?: source (?P<source>[^\s|]+) count (?P<count>\d+))?",
    doc_template="ping <destination> [source <source> count <count>]",
)
class PingParser(BaseParser[PingResult, "PingResultWithNulls"]):
    """Parse ping on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> PingResult:
        """Separate the probe records from the printed statistics."""
        rows = list(lines(output, r"ping \S+(?: source \S+ count \d+)?"))
        if not rows or not (header := _HEADER.fullmatch(rows[0])):
            raise ValueError(f"Expected ping heading: {rows[:1]}")
        data = row_fields(header, data_bytes=int)
        title = f"--- {header['destination']} ping statistics ---"
        if title not in rows:
            raise ValueError(f"Missing {title}")
        index = rows.index(title)
        if packets := _packets(rows[1:index]):
            data["packet_data"] = packets
        data.update(
            fields(
                rows[index + 1 :],
                _STATS,
                packets_transmitted=int,
                packets_received=int,
                packet_loss_percent=float,
                rtt_min_ms=float,
                rtt_avg_ms=float,
                rtt_max_ms=float,
            )
        )
        if not any(re.fullmatch(_STATS[0], row) for row in rows[index + 1 :]):
            raise ValueError("Missing ping statistics")
        return cast(PingResult, data)
