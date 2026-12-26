"""Parse IOS-XE MPLS IPv4 and TE tunnel traceroutes."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.traceroute import HopNumber
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._mpls import (
    NUMBER,
    PLACEHOLDER,
    EchoCode,
    MplsLines,
    echo_codes,
    has_value,
)
from muninn.parsers.iosxe._routing import add, interface
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.traceroute_mpls import TracerouteMplsResultWithNulls


class Hop(TypedDict):
    """An MPLS hop with its optional return code, label, and latency."""

    address: NotRequired[str]
    code: NotRequired[str]
    mru: NotRequired[int]
    label: NotRequired[int | str]
    exp: NotRequired[int]
    rtt_ms: NotRequired[int]


class TracerouteMplsResult(TypedDict):
    """MPLS trace settings and responses by printed hop number."""

    destination: str
    lsp: NotRequired[str]
    timeout_seconds: NotRequired[int]
    codes: dict[EchoCode, str]
    hops: dict[HopNumber, Hop]


_HOP = (
    rf"(?:(\S)\s+)?(\d+)(?:\s+(?:({IPV4_ADDRESS})|{PLACEHOLDER}))?"
    rf"(?:\s+MRU {NUMBER})?(?:\s+\[Labels: ({PLACEHOLDER}|\S+) Exp: {NUMBER}\])?"
    rf"(?:\s+{NUMBER} ms)?"
)


def _hop(row: re.Match[str], codes: dict[str, str]) -> Hop:
    code, _, address, mru, label, exp, rtt = row.groups()
    hop = Hop()
    if address:
        hop["address"] = address
    elif not code:
        raise ValueError(f"Missing MPLS responder and code: {row[0]}")
    if code:
        if code not in codes:
            raise ValueError(f"Unlisted MPLS code: {row[0]}")
        hop["code"] = code
    if mru:
        hop["mru"] = int(mru)
    if label and has_value(label):
        hop["label"] = int(label) if label.isdecimal() else label
    if exp:
        hop["exp"] = int(exp)
    if rtt:
        hop["rtt_ms"] = int(rtt)
    return hop


def _hops(lines: MplsLines, codes: dict[str, str]) -> dict[str, Hop]:
    hops: dict[str, Hop] = {}
    while lines.line:
        row = lines.take(_HOP)
        add(hops, row[2], _hop(row, codes), row[0])
    if not hops:
        raise ValueError("Missing MPLS hops")
    return hops


@register(
    OS.CISCO_IOSXE,
    r"traceroute mpls traffic-eng tunnel (?P<tunnel>\d+)",
    doc_template="traceroute mpls traffic-eng tunnel <tunnel>",
)
@register(
    OS.CISCO_IOSXE,
    rf"traceroute mpls ipv4 (?P<address>{IPV4_ADDRESS}) (?P<mask>{IPV4_ADDRESS})",
    doc_template="traceroute mpls ipv4 <address> <mask>",
)
class TracerouteMplsParser(
    BaseParser[TracerouteMplsResult, "TracerouteMplsResultWithNulls"]
):
    """Parse the label switched path to a prefix or through a tunnel."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> TracerouteMplsResult:
        """Read the target, return code legend, and hop rows."""
        lines = MplsLines(command_body(output, r"traceroute mpls .+"))
        header = lines.take(
            rf"Tracing MPLS (?:Label Switched Path to ({IPV4_PREFIX})"
            rf"|TE Label Switched Path on (\S+)(?: (.+))?), timeout is {NUMBER} seconds"
        )
        codes = echo_codes(lines)
        result = TracerouteMplsResult(
            destination=header[1] or interface(header[2]),
            codes=codes,
            hops=_hops(lines, codes),
        )
        if header[3] and has_value(header[3]):
            result["lsp"] = header[3]
        if header[4]:
            result["timeout_seconds"] = int(header[4])
        return result
