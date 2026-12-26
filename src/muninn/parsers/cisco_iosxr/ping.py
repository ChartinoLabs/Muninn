"""Parser for 'ping' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.ping import PingResultWithNulls

PacketNumber = Annotated[str, SchemaDoc("Packet number in send order, starting at 1.")]


class PingPacketData(TypedDict):
    """Per-packet ping result."""

    result: str


class PingResult(TypedDict):
    """Schema for 'ping' parsed output.

    RTT fields are only present when at least one reply was received.
    """

    destination: NotRequired[str]
    echo_count: NotRequired[int]
    packet_size_bytes: NotRequired[int]
    timeout_seconds: NotRequired[int]
    packets_sent: int
    packets_received: int
    success_rate_percent: int
    packet_data: NotRequired[dict[PacketNumber, PingPacketData]]
    rtt_min_ms: NotRequired[int]
    rtt_avg_ms: NotRequired[int]
    rtt_max_ms: NotRequired[int]


_SUCCESS_RATE_RE = re.compile(
    r"Success rate is (?P<success_rate>\d+) percent"
    r" \((?P<received>\d+)/(?P<sent>\d+)\)"
    r"(?:,\s*round-trip min/avg/max\s*=\s*"
    r"(?P<rtt_min>\d+)/(?P<rtt_avg>\d+)/(?P<rtt_max>\d+)\s*ms)?"
)

_PACKET_LINE_RE = re.compile(r"^[!.UQM&?]+$")

_PACKET_RESULT_MAP: dict[str, str] = {
    "!": "successful",
    ".": "failed",
    "U": "unreachable",
    "Q": "source_quench",
    "M": "cannot_fragment",
    "&": "time_exceeded",
    "?": "unknown",
}


_SENDING = re.compile(
    r"Sending (\d+), (\d+)-byte ICMP Echos to ([^,\s]+),? timeout is (\d+) seconds:"
)


@register(
    OS.CISCO_IOSXR,
    r"ping (?P<address>[^\s|]+)(?: source (?P<source>[^\s|]+) repeat (?P<count>\d+))?",
    doc_template="ping <address> [source <source> repeat <count>]",
)
@register(OS.CISCO_IOSXR, "ping")
class PingParser(BaseParser["PingResult", "PingResultWithNulls"]):
    """Parser for 'ping' command on Cisco IOS-XR.

    Example output::

        Fri Dec 22 17:30:39.512 BRA
        Type escape sequence to abort.
        Sending 5, 100-byte ICMP Echos to 10.191.129.114, timeout is 2 seconds:
        !!!!!
        Success rate is 100 percent (5/5), round-trip min/avg/max = 1/1/1 ms
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> PingResult:
        """Parse 'ping' output into structured data.

        Args:
            output: Raw CLI output from 'ping' command.

        Returns:
            Parsed ping result with success rate, packet counts,
            and optional RTT statistics.

        Raises:
            ValueError: If no success rate line is found in the output.
        """
        packet_symbols: list[str] = []
        sending = None

        for line in output.splitlines():
            stripped = line.strip()
            if header := _SENDING.fullmatch(stripped):
                sending = header
                continue
            match = _SUCCESS_RATE_RE.search(line)
            if match:
                result: PingResult = {
                    "success_rate_percent": int(match.group("success_rate")),
                    "packets_received": int(match.group("received")),
                    "packets_sent": int(match.group("sent")),
                }
                if sending:
                    result.update(
                        echo_count=int(sending[1]),
                        packet_size_bytes=int(sending[2]),
                        destination=sending[3],
                        timeout_seconds=int(sending[4]),
                    )
                if packet_symbols or result["packets_sent"] == 0:
                    result["packet_data"] = {
                        str(index): PingPacketData(
                            result=_PACKET_RESULT_MAP.get(symbol, "unknown"),
                        )
                        for index, symbol in enumerate(packet_symbols, start=1)
                    }

                if match.group("rtt_min") is not None:
                    result["rtt_min_ms"] = int(match.group("rtt_min"))
                    result["rtt_avg_ms"] = int(match.group("rtt_avg"))
                    result["rtt_max_ms"] = int(match.group("rtt_max"))

                return result

            if _PACKET_LINE_RE.fullmatch(stripped):
                packet_symbols.extend(stripped)

        msg = "No success rate line found in ping output"
        raise ValueError(msg)
