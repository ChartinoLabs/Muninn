"""Parse Junos ping output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    NUMBER,
    PLACEHOLDER,
    insert,
    match_row,
    output_lines,
)
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.ping import PingResultWithNulls


class Reply(TypedDict):
    """One ICMP echo reply."""

    bytes: NotRequired[int]
    source_address: str
    ttl: NotRequired[int]
    hlim: NotRequired[int]
    time_ms: NotRequired[float]


class RoundTrip(TypedDict):
    """Round-trip times in milliseconds."""

    min_ms: NotRequired[float]
    avg_ms: NotRequired[float]
    max_ms: NotRequired[float]
    stddev_ms: NotRequired[float]


class PingResult(TypedDict):
    """Ping endpoints, packet sizes, replies, and summary statistics."""

    destination: NotRequired[str]
    destination_address: str
    source_address: NotRequired[str]
    packet_bytes: NotRequired[int]
    ip_header_bytes: NotRequired[int]
    icmp_header_bytes: NotRequired[int]
    data_bytes: int
    replies: NotRequired[dict[SequenceNumber, Reply]]
    packets_transmitted: NotRequired[int]
    packets_received: NotRequired[int]
    packet_loss_percent: NotRequired[float]
    round_trip: NotRequired[RoundTrip]


_IPV4 = re.compile(r"PING (\S+) \((\S+)\): (\d+) data bytes")
_IPV6 = re.compile(r"PING6\((\d+)=(\d+)\+(\d+)\+(\d+) bytes\) (\S+) --> (\S+)")
_NUMBER = rf"(\d+(?:\.\d+)?|{PLACEHOLDER})"
_REPLY = re.compile(
    rf"({NUMBER}) bytes from (\S+)[:,] icmp_seq=(\d+) (ttl|hlim)=({NUMBER}) time="
    + _NUMBER
    + r" ms"
)
_TOTALS = re.compile(
    rf"({NUMBER}) packets? transmitted, ({NUMBER}) packets? received, "
    + _NUMBER
    + r"% packet loss"
)
_RTT = re.compile(
    r"round-trip min/avg/max/std-?dev = " + "/".join([_NUMBER] * 4) + r" ms"
)


def _round_trip(lines: list[str]) -> RoundTrip | None:
    timing = None
    if lines and (match := _RTT.fullmatch(lines[-1])):
        lines.pop()
        timing = RoundTrip()
        if populated(match[1]):
            timing["min_ms"] = float(match[1])
        if populated(match[2]):
            timing["avg_ms"] = float(match[2])
        if populated(match[3]):
            timing["max_ms"] = float(match[3])
        if populated(match[4]):
            timing["stddev_ms"] = float(match[4])
    return timing


def _summary(lines: list[str]) -> PingResult:
    timing = _round_trip(lines)
    if len(lines) < 3:
        raise ValueError(f"Incomplete ping: {lines}")
    counts = match_row(_TOTALS, lines.pop())
    heading = match_row(re.compile(r"--- (\S+) ping6? statistics ---"), lines.pop())
    header = lines.pop(0)
    if m := _IPV4.fullmatch(header):
        result = PingResult(
            destination=m[1],
            destination_address=m[2],
            data_bytes=int(m[3]),
        )
    else:
        m = match_row(_IPV6, header)
        result = PingResult(
            packet_bytes=int(m[1]),
            ip_header_bytes=int(m[2]),
            icmp_header_bytes=int(m[3]),
            data_bytes=int(m[4]),
            source_address=m[5],
            destination_address=m[6],
        )
    if heading[1] not in {result.get("destination"), result["destination_address"]}:
        raise ValueError(f"Unexpected ping destination: {heading[0]}")
    if populated(counts[1]):
        result["packets_transmitted"] = int(counts[1])
    if populated(counts[2]):
        result["packets_received"] = int(counts[2])
    if populated(counts[3]):
        result["packet_loss_percent"] = float(counts[3])
    if timing:
        result["round_trip"] = timing
    return result


@register(
    OS.JUNIPER_JUNOS,
    r"ping (?P<address>[^\s|]+) source (?P<source>[^\s|]+) "
    r"size (?P<size>\d+) do-not-fragment",
    doc_template="ping <address> source <source> size <size> do-not-fragment",
)
@register(
    OS.JUNIPER_JUNOS,
    r"ping (?P<address>[^\s|]+) ttl (?P<ttl>\d+) "
    r"count (?P<count>\d+) wait (?P<wait>\d+)",
    doc_template="ping <address> ttl <ttl> count <count> wait <wait>",
)
@register(
    OS.JUNIPER_JUNOS,
    r"ping (?P<address>[^\s|]+) count (?P<count>\d+)",
    doc_template="ping <address> count <count>",
)
class PingParser(BaseParser[PingResult, "PingResultWithNulls"]):
    """Parse Junos IPv4 and IPv6 ping results."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> PingResult:
        """Key replies by ICMP sequence and retain the reported totals."""
        lines = output_lines(output, r"ping \S+(?: .+)?")
        result = _summary(lines)
        if lines and lines[-1] == "^C":
            lines.pop()
        for line in lines:
            m = match_row(_REPLY, line)
            reply = Reply(source_address=m[2])
            if populated(m[1]):
                reply["bytes"] = int(m[1])
            if populated(m[6]):
                reply["time_ms"] = float(m[6])
            if populated(m[5]):
                if m[4] == "ttl":
                    reply["ttl"] = int(m[5])
                else:
                    reply["hlim"] = int(m[5])
            insert(result.setdefault("replies", {}), m[3], reply, line)
        return result
