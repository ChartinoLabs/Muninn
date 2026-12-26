"""Read standard and rapid Nokia SR OS ping results."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag

from ._router_table import match_row, read_number
from ._tables import add_entry, reported

if TYPE_CHECKING:
    from muninn.nulls.nokia_sros.ping import PingResultWithNulls


class PingReply(TypedDict):
    """An ICMP reply or timeout for a sequence number."""

    bytes: NotRequired[int]
    source: NotRequired[str]
    ttl: NotRequired[int]
    time_ms: NotRequired[float]
    error: NotRequired[str]


class PingResult(TypedDict):
    """Probe details and statistics with independently printed destinations."""

    destination: str
    data_bytes: int
    replies: NotRequired[dict[SequenceNumber, PingReply]]
    rapid_results: NotRequired[str]
    send_errors: NotRequired[list[str]]
    statistics_destination: str
    packets_transmitted: int
    packets_bounced: NotRequired[int]
    packets_received: int
    duplicates: NotRequired[int]
    packet_loss_percent: NotRequired[float]
    rtt_min_ms: NotRequired[float]
    rtt_avg_ms: NotRequired[float]
    rtt_max_ms: NotRequired[float]
    rtt_stddev_ms: NotRequired[float]


_NUMBER = r"\d+(?:\.\d+)?"
_REPLY = re.compile(
    r"(\d+) bytes from (\S+): icmp_seq=(\d+) ttl=(\S+) "
    rf"time=({_NUMBER})ms\."
)
_TOTALS = (
    r"(\d+) packets transmitted, (?:(\d+) packets bounced, )?"
    rf"(\d+) packets received, (?:(\d+) duplicates|({_NUMBER})% packet loss)"
)
_RTT = (
    rf"round-trip min = ({_NUMBER})ms, avg = ({_NUMBER})ms, "
    rf"max = ({_NUMBER})ms, stddev = ({_NUMBER})ms"
)


def _probe(result: PingResult, line: str) -> None:
    if row := _REPLY.fullmatch(line):
        reply = PingReply(bytes=int(row[1]), source=row[2], time_ms=float(row[5]))
        if reported(row[4]):
            reply["ttl"] = read_number(row[4], line)
        add_entry(result.setdefault("replies", {}), row[3], reply, line)
    elif timeout := re.fullmatch(r"(.+)\. icmp_seq=(\d+)\.", line):
        add_entry(
            result.setdefault("replies", {}),
            timeout[2],
            PingReply(error=timeout[1]),
            line,
        )
    elif line.startswith("Send failed. "):
        result.setdefault("send_errors", []).append(line)
    elif re.fullmatch(r"[.!]+", line):
        result["rapid_results"] = result.get("rapid_results", "") + line
    else:
        raise ValueError(f"Invalid ping response: {line}")


def _statistics(result: PingResult, lines: list[str]) -> None:
    if not lines:
        raise ValueError("Missing ping counts")
    row = match_row(_TOTALS, lines[0])
    result["packets_transmitted"] = int(row[1])
    result["packets_received"] = int(row[3])
    if row[2]:
        result["packets_bounced"] = int(row[2])
    if row[4]:
        result["duplicates"] = int(row[4])
    if row[5]:
        result["packet_loss_percent"] = float(row[5])
    if len(lines) > 1:
        rtt = match_row(_RTT, lines[1])
        result.update(
            rtt_min_ms=float(rtt[1]),
            rtt_avg_ms=float(rtt[2]),
            rtt_max_ms=float(rtt[3]),
            rtt_stddev_ms=float(rtt[4]),
        )
    if len(lines) > 2:
        raise ValueError(f"Unexpected ping row: {lines[2]}")


@register(
    OS.NOKIA_SROS, r"ping (?P<destination>[^\s|]+)", doc_template="ping <destination>"
)
@register(OS.NOKIA_SROS, "ping")
class PingParser(BaseParser[PingResult, "PingResultWithNulls"]):
    """Parse ICMP echo output, including rapid mode and send failures."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> PingResult:
        """Retain each response and the printed summary."""
        body = command_body(output, r"ping(?: \S+)?")
        lines = [line.strip() for line in body.splitlines() if line.strip()]
        if not lines:
            raise ValueError("Missing ping header")
        header = match_row(r"PING (\S+) (\d+) data bytes", lines[0])
        result = cast(
            PingResult, {"destination": header[1], "data_bytes": int(header[2])}
        )
        for index, line in enumerate(lines[1:], 1):
            if stats := re.fullmatch(r"---- (\S+) PING Statistics ----", line):
                result["statistics_destination"] = stats[1]
                _statistics(result, lines[index + 1 :])
                return result
            _probe(result, line)
        raise ValueError("Missing ping statistics")
