"""Parse IOS-XE IPv6 and MPLS echo requests and responses."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.ping import _PACKET_LINE_RE
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._mpls import (
    NUMBER,
    EchoCode,
    MplsLines,
    echo_codes,
    has_value,
)
from muninn.parsers.iosxe._routing import add, interface
from muninn.patterns import INTERFACE_ARGUMENT, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.ping import PingResultWithNulls

RequestId = Annotated[str, SchemaDoc("Request number printed in the multicast reply.")]


class Reply(TypedDict):
    """One reply in arrival order, including repeated responders."""

    address: str
    rtt_ms: NotRequired[int]


class Request(TypedDict):
    """Replies or timeout for a multicast request."""

    replies: NotRequired[list[Reply]]
    timed_out: NotRequired[bool]


class PingResult(TypedDict):
    """Echo settings, individual outcomes, and reported success statistics."""

    echo_count: NotRequired[int]
    packet_size_bytes: NotRequired[int]
    protocol: str
    destination: str
    timeout_seconds: NotRequired[int]
    lsp: NotRequired[str]
    send_interval_ms: NotRequired[int]
    codes: NotRequired[dict[EchoCode, str]]
    packet_codes: NotRequired[str]
    output_interface: NotRequired[str]
    source_address: NotRequired[str]
    error: NotRequired[str]
    requests: NotRequired[dict[RequestId, Request]]
    packets_sent: NotRequired[int]
    packets_received: NotRequired[int]
    success_rate_percent: NotRequired[int]
    rtt_min_ms: NotRequired[int]
    rtt_avg_ms: NotRequired[int]
    rtt_max_ms: NotRequired[int]
    multicast_replies: NotRequired[int]
    errors: NotRequired[int]
    total_time_elapsed_ms: NotRequired[int]


_SENDING = rf"Sending {NUMBER}, {NUMBER}-byte (\S+) Echos to (\S+)"
_SUCCESS = (
    rf"Success rate is {NUMBER} percent \({NUMBER}/{NUMBER}\)"
    rf"(?:,\s*round-trip min/avg/max\s*=\s*{NUMBER}/{NUMBER}/{NUMBER}\s*ms)?"
)


def _summary(
    lines: MplsLines, header: re.Match[str], timeout: str | None
) -> PingResult:
    result = PingResult(protocol=header[3], destination=header[4])
    if header[1]:
        result["echo_count"] = int(header[1])
    if header[2]:
        result["packet_size_bytes"] = int(header[2])
    if timeout:
        result["timeout_seconds"] = int(timeout)
    rate, received, sent, low, avg, high = lines.take(_SUCCESS).groups()
    if rate:
        result["success_rate_percent"] = int(rate)
    if received:
        result["packets_received"] = int(received)
    if sent:
        result["packets_sent"] = int(sent)
    if low:
        result["rtt_min_ms"] = int(low)
    if avg:
        result["rtt_avg_ms"] = int(avg)
    if high:
        result["rtt_max_ms"] = int(high)
    return result


def _requests(lines: MplsLines) -> dict[str, Request]:
    requests: dict[str, Request] = {}
    while lines.line.startswith(("Request ", "Reply ")):
        if row := lines.accept(r"Request (\d+) timed out"):
            add(requests, row[1], Request(timed_out=True), row[0])
        else:
            reply = lines.take(
                rf"Reply to request (\d+) received from (\S+), {NUMBER} ms"
            )
            request = requests.setdefault(reply[1], {})
            if "timed_out" in request:
                raise ValueError(f"Reply after timeout: {reply[0]}")
            entry = Reply(address=reply[2])
            if reply[3]:
                entry["rtt_ms"] = int(reply[3])
            request.setdefault("replies", []).append(entry)
    return requests


def _packet_codes(lines: MplsLines, pattern: str) -> str:
    """Long runs of per-packet symbols wrap across multiple lines."""
    rows = []
    while row := lines.accept(pattern):
        rows.append(row[0])
    return "".join(rows)


def _ipv6(lines: MplsLines) -> PingResult:
    port = lines.accept(r"Output Interface: (.+)")
    lines.accept(r"Type escape sequence to abort\.")
    header = lines.take(_SENDING + rf", timeout is {NUMBER} seconds:")
    source = lines.accept(r"Packet sent with a source address of (\S+)")
    error = lines.accept(r"% (.+)")
    requests = _requests(lines)
    symbols = _packet_codes(lines, _PACKET_LINE_RE.pattern)
    result = _summary(lines, header, header[5])
    if port and has_value(port[1]):
        result["output_interface"] = interface(port[1])
    if source and has_value(source[1]):
        result["source_address"] = source[1]
    if error:
        result["error"] = error[1]
    if requests:
        result["requests"] = requests
    if symbols:
        result["packet_codes"] = symbols
    if counts := lines.accept(rf"{NUMBER} multicast replies and {NUMBER} errors\."):
        if counts[1]:
            result["multicast_replies"] = int(counts[1])
        if counts[2]:
            result["errors"] = int(counts[2])
    return result


def _mpls(lines: MplsLines, header: re.Match[str]) -> PingResult:
    timing = lines.take(
        rf"timeout is {NUMBER} seconds, send interval is {NUMBER} msec:"
    )
    codes = echo_codes(lines)
    symbols = _packet_codes(lines, f"[{re.escape(''.join(codes))}]+")
    result = _summary(lines, header, timing[1])
    if header[4].lower().startswith("tu"):
        result["destination"] = interface(header[4])
    if header[5] and has_value(header[5]):
        result["lsp"] = header[5]
    if timing[2]:
        result["send_interval_ms"] = int(timing[2])
    result["codes"] = codes
    if symbols:
        result["packet_codes"] = symbols
    if (elapsed := lines.accept(rf"Total Time Elapsed {NUMBER} ms")) and elapsed[1]:
        result["total_time_elapsed_ms"] = int(elapsed[1])
    return result


@register(
    OS.CISCO_IOSXE,
    r"ping ipv6 (?P<destination>[^\s|]+)"
    rf"(?: (?P<interface>(?!.*\|){INTERFACE_ARGUMENT}))?",
    doc_template="ping ipv6 <destination> [<interface>]",
)
@register(
    OS.CISCO_IOSXE,
    rf"ping mpls ip (?P<address>{IPV4_ADDRESS}) (?P<mask>{IPV4_ADDRESS})"
    r" repeat (?P<count>\d+)",
    doc_template="ping mpls ip <address> <mask> repeat <count>",
)
@register(
    OS.CISCO_IOSXE,
    r"ping mpls traffic-eng tunnel (?P<tunnel>\d+)",
    doc_template="ping mpls traffic-eng tunnel <tunnel>",
)
@register(
    OS.CISCO_IOSXE,
    rf"ping mpls pseudowire (?P<address>{IPV4_ADDRESS}) (?P<vc_id>\d+)"
    r"(?: reply (?P<reply_option>[^|\s]+(?: [^|\s]+)*))?",
    doc_template="ping mpls pseudowire <address> <vc-id> [reply <reply-option>]",
)
@register(
    OS.CISCO_IOSXE,
    r"ping mpls tp tunnel-tp (?P<tunnel>\d+) lsp (?P<selector>[^\s|]+)"
    r" channel ip repeat (?P<count>\d+)",
    doc_template=(
        "ping mpls tp tunnel-tp <tunnel> lsp <selector> channel ip repeat <count>"
    ),
)
class PingParser(BaseParser[PingResult, "PingResultWithNulls"]):
    """Read IPv6 and MPLS ping reports with their common success line."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> PingResult:
        """Preserve the requested echo count separately from actual packets sent."""
        lines = MplsLines(command_body(output, r"ping (?:ipv6|mpls) .+"))
        header = lines.accept(_SENDING + r"(?: (.+))?,")
        result = _mpls(lines, header) if header else _ipv6(lines)
        lines.finish()
        return result
