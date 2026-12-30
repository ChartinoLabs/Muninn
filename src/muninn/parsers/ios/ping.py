"""Parser for 'ping' command on IOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._mpls import NUMBER
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.ping import PingResultWithNulls

PacketNumber = Annotated[str, SchemaDoc("Packet number in send order, starting at 1.")]
RequestId = Annotated[str, SchemaDoc("Request number printed in a broadcast reply.")]


class Reply(TypedDict):
    """One broadcast reply in arrival order."""

    address: str
    rtt_ms: NotRequired[int]


class Request(TypedDict):
    """Replies to a single echo request, including repeated responders."""

    replies: list[Reply]


class PingPacketData(TypedDict):
    """Per-packet ping result."""

    result: str


class PingResult(TypedDict):
    """Schema for 'ping' parsed output.

    Directed broadcasts report individual replies without a success summary.
    """

    echo_count: NotRequired[int]
    packet_size_bytes: NotRequired[int]
    protocol: NotRequired[str]
    destination: NotRequired[str]
    timeout_seconds: NotRequired[int]
    requests: NotRequired[dict[RequestId, Request]]
    packets_sent: NotRequired[int]
    packets_received: NotRequired[int]
    success_rate_percent: NotRequired[int]
    packet_data: NotRequired[dict[PacketNumber, PingPacketData]]
    rtt_min_ms: NotRequired[int]
    rtt_avg_ms: NotRequired[int]
    rtt_max_ms: NotRequired[int]


# --- Regex patterns ---

# Success rate line:
#   Success rate is 100 percent (5/5), round-trip min/avg/max = 1/2/10 ms
#   Success rate is 0 percent (0/5)
_SUCCESS_RATE_RE = re.compile(
    r"Success rate is (?P<success_rate>\d+) percent"
    r" \((?P<received>\d+)/(?P<sent>\d+)\)"
    r"(?:,\s*round-trip min/avg/max\s*=\s*"
    r"(?P<rtt_min>\d+)/(?P<rtt_avg>\d+)/(?P<rtt_max>\d+)\s*ms)?"
)

_PACKET_LINE_RE = re.compile(r"^[!.UQM&?]+$")


_PACKET_RESULT_MAP = {
    "!": "successful",
    ".": "failed",
    "U": "unreachable",
    "Q": "source_quench",
    "M": "cannot_fragment",
    "&": "time_exceeded",
    "?": "unknown",
}


def _broadcast(output: str) -> PingResult:
    """Read the requested count separately from the replies it produced."""
    output = command_body(output, r"ping(?: \S+)?")
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if lines and lines[0] == "Type escape sequence to abort.":
        lines.pop(0)
    if not lines or not (
        header := re.fullmatch(
            rf"Sending {NUMBER}, {NUMBER}-byte (\S+) Echos to ({IPV4_ADDRESS}), "
            rf"timeout is {NUMBER} seconds:",
            lines[0],
        )
    ):
        raise ValueError(
            f"Missing ping summary or invalid broadcast header: {lines[:1]}"
        )
    requests: dict[str, Request] = {}
    for line in lines[1:]:
        reply = re.fullmatch(
            rf"Reply to request (\d+) from ({IPV4_ADDRESS}), {NUMBER} ms", line
        )
        if not reply:
            raise ValueError(f"Invalid broadcast reply: {line}")
        request = requests.setdefault(reply[1], Request(replies=[]))
        entry = Reply(address=reply[2])
        if reply[3]:
            entry["rtt_ms"] = int(reply[3])
        request["replies"].append(entry)
    if not requests:
        raise ValueError("No success rate or broadcast replies found in ping output")
    result = PingResult(protocol=header[3], destination=header[4], requests=requests)
    if header[1]:
        result["echo_count"] = int(header[1])
    if header[2]:
        result["packet_size_bytes"] = int(header[2])
    if header[5]:
        result["timeout_seconds"] = int(header[5])
    return result


@register(OS.CISCO_IOSXE, r"ping (?P<destination>\S+)")
@register(OS.CISCO_IOSXE, "ping")
@register(OS.CISCO_IOS, r"ping (?P<destination>\S+)")
@register(OS.CISCO_IOS, "ping")
class PingParser(BaseParser["PingResult", "PingResultWithNulls"]):
    """Parser for 'ping' command.

    Example output:
        Type escape sequence to abort.
        Sending 5, 100-byte ICMP Echos to 192.168.0.1, timeout is 2 seconds:
        !!!!!
        Success rate is 100 percent (5/5), round-trip min/avg/max = 1/2/10 ms
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> PingResult:
        """Parse 'ping' output into structured data.

        Args:
            output: Raw CLI output from 'ping' command.

        Returns:
            Ping statistics or the replies to each broadcast request.

        Raises:
            ValueError: If neither a summary nor broadcast replies are present.
        """
        packet_symbols: list[str] = []

        for line in output.splitlines():
            match = _SUCCESS_RATE_RE.search(line)
            if match:
                result: PingResult = {
                    "success_rate_percent": int(match.group("success_rate")),
                    "packets_received": int(match.group("received")),
                    "packets_sent": int(match.group("sent")),
                }
                if packet_symbols or result["packets_sent"] == 0:
                    result["packet_data"] = {
                        str(index): {"result": _PACKET_RESULT_MAP[symbol]}
                        for index, symbol in enumerate(packet_symbols, start=1)
                    }
                if match.group("rtt_min") is not None:
                    result["rtt_min_ms"] = int(match.group("rtt_min"))
                    result["rtt_avg_ms"] = int(match.group("rtt_avg"))
                    result["rtt_max_ms"] = int(match.group("rtt_max"))

                return result

            stripped = line.strip()
            if _PACKET_LINE_RE.fullmatch(stripped):
                packet_symbols.extend(stripped)

        return _broadcast(output)
