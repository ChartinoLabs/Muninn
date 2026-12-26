"""Parse Cisco ASA and FTD ICMP echo results."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import counters
from muninn.parsers.ios.ping import _PACKET_LINE_RE, _SUCCESS_RATE_RE
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._command_output import command_body
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.ping import PingResultWithNulls


class PingResult(TypedDict):
    """Probe settings, printed packet symbols, and response statistics."""

    destination: str
    packets_requested: int
    packet_size_bytes: int
    timeout_seconds: int
    protocol: str
    packets_sent: int
    packets_received: int
    success_rate_percent: int
    packet_symbols: NotRequired[str]
    rtt_min_ms: NotRequired[int]
    rtt_avg_ms: NotRequired[int]
    rtt_max_ms: NotRequired[int]


_SENDING = re.compile(
    r"Sending (\d+), (\d+)-byte (\S+) Echos to (\S+), timeout is (\d+) seconds:"
)


@register(OS.CISCO_ASA, "ping")
@register(
    OS.CISCO_FTD, r"ping (?P<destination>[^\s|]+)", doc_template="ping <destination>"
)
@register(OS.CISCO_FTD, "ping")
class PingParser(BaseParser[PingResult, "PingResultWithNulls"]):
    """Read ICMP probe settings and outcomes on ASA and FTD."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> PingResult:
        """Preserve the order of the printed result symbols."""
        body = command_body(output, r"ping(?: \S+)?")
        lines = [line.strip() for line in body.splitlines() if line.strip()]
        if lines and lines[0] == "Type escape sequence to abort.":
            lines.pop(0)
        if len(lines) < 2 or not (sending := _SENDING.fullmatch(lines[0])):
            raise ValueError(f"Missing ping settings: {lines[:1]}")
        summary, separator, timing = lines[-1].partition(",")
        if not (stats := _SUCCESS_RATE_RE.fullmatch(summary)):
            raise ValueError(f"Invalid ping statistics: {lines[-1]}")
        result = PingResult(
            packets_requested=int(sending[1]),
            packet_size_bytes=int(sending[2]),
            protocol=sending[3],
            destination=sending[4],
            timeout_seconds=int(sending[5]),
            success_rate_percent=int(stats["success_rate"]),
            packets_received=int(stats["received"]),
            packets_sent=int(stats["sent"]),
        )
        for line in lines[1:-1]:
            if not _PACKET_LINE_RE.fullmatch(line):
                raise ValueError(f"Unexpected ping row: {line}")
            result["packet_symbols"] = result.get("packet_symbols", "") + line
        if separator:
            rtt = re.fullmatch(
                r"\s*round-trip min/avg/max\s*=\s*"
                rf"({NUMBER})/({NUMBER})/({NUMBER})\s*ms",
                timing,
            )
            if not rtt:
                raise ValueError(f"Invalid ping statistics: {lines[-1]}")
            keys = ("rtt_min_ms", "rtt_avg_ms", "rtt_max_ms")
            cast(dict, result).update(counters(keys, *rtt.groups()))
        return result
