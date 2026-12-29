"""Parse Fortinet FortiOS 'execute ping' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.fortinet_fortios._fortios_fields import (
    insert,
    lines,
    match_row,
    read_fields,
)
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.execute_ping import ExecutePingResultWithNulls


class Reply(TypedDict, total=False):
    """ICMP echo reply."""

    bytes: int
    address: Required[str]
    ttl: int
    time_ms: float


class ExecutePingResult(TypedDict):
    """Ping destination, responses, send errors and summary."""

    destination: str
    address: str
    data_bytes: int
    replies: NotRequired[dict[SequenceNumber, Reply]]
    errors: NotRequired[list[str]]
    packets_transmitted: int
    packets_received: int
    packet_loss_percent: float
    min_ms: NotRequired[float]
    avg_ms: NotRequired[float]
    max_ms: NotRequired[float]


_REPLY = r"(\S+) bytes from (\S+): icmp_seq=(\d+) ttl=(\S+) time=(\S+) ms"
_TOTALS = (
    r"(\d+) packets transmitted, (\d+) packets received, (\d+(?:\.\d+)?)% packet loss"
)
_TIME = r"(\d+(?:\.\d+)?)"
_RTT = rf"round-trip min/avg/max = {_TIME}/{_TIME}/{_TIME} ms"


@register(OS.FORTINET_FORTIOS, "execute ping")
@register(
    OS.FORTINET_FORTIOS,
    r"execute ping (?P<destination>[^\s|]+)",
    doc_template="execute ping <destination>",
)
class ExecutePingParser(BaseParser[ExecutePingResult, "ExecutePingResultWithNulls"]):
    """Parse 'execute ping'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ExecutePingResult:
        """Read echo replies and the reported packet statistics."""
        rows = lines(output)
        if len(rows) < 3:
            raise ValueError(f"Incomplete ping: {rows}")
        destination, address, size = match_row(
            r"PING (\S+) \((\S+)\): (\d+) data bytes", rows[0]
        ).groups()
        rtt = re.fullmatch(_RTT, rows[-1])
        if rtt:
            rows.pop()
        sent, received, loss = match_row(_TOTALS, rows.pop()).groups()
        match_row(
            r"--- " + re.escape(destination) + r" ping statistics ---", rows.pop()
        )
        result = ExecutePingResult(
            destination=destination,
            address=address,
            data_bytes=int(size),
            packets_transmitted=int(sent),
            packets_received=int(received),
            packet_loss_percent=float(loss),
        )
        if rtt:
            result["min_ms"], result["avg_ms"], result["max_ms"] = map(
                float, rtt.groups()
            )
        for row in rows[1:]:
            if row.startswith("sendto "):
                result.setdefault("errors", []).append(row)
            else:
                length, source, seq, ttl, time = match_row(_REPLY, row).groups()
                reply = Reply(address=source)
                read_fields(
                    cast(dict, reply),
                    Reply,
                    ("bytes", "ttl", "time_ms"),
                    (length, ttl, time),
                    row,
                )
                insert(result.setdefault("replies", {}), seq, reply, row)
        return result
