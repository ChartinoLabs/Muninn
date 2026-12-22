"""Parser for 'traceroute' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.traceroute import TracerouteResultWithNulls

_TRACE_HEADER_RE = re.compile(
    rf"Tracing the route to\s+(?:(\S+)\s+\()?({IPV4_ADDRESS})\)?"
)
_HOP_LINE_RE = re.compile(r"^(\d+)\s+(.+)$")
_RESPONDER_RE = re.compile(
    rf"(?:(?P<host>\S+)\s+\()?(?P<address>{IPV4_ADDRESS})\)?"
    r"(?:\s+\[AS (?P<asn>\d+(?:\.\d+)?)\])?"
    r"(?:\s+\[MPLS: Labels? (?P<labels>\d+(?:/\d+)*) Exp (?P<exp>\d+)\])?"
)
_VRF_RE = re.compile(r"\(([^/]+)/(\d+),\s+([^/]+)/(\d+)\)")
_PROBE_RTT_RE = re.compile(r"(\d+)\s+msec")


ProbeNumber = Annotated[str, SchemaDoc("Probe number within the hop, starting at 1.")]
HopNumber = Annotated[str, SchemaDoc("Hop number.")]


class MplsLabel(TypedDict):
    """Schema for an MPLS label entry."""

    label: int
    exp: int


class ProbeEntry(TypedDict):
    """Schema for a single traceroute probe result."""

    address: NotRequired[str]
    rtt: NotRequired[Annotated[float, SchemaDoc("Round-trip time in milliseconds.")]]
    mpls_label: NotRequired[MplsLabel]
    mpls_labels: NotRequired[list[int]]
    mpls_exp: NotRequired[int]
    host: NotRequired[str]
    as_number: NotRequired[str]
    vrf_in: NotRequired[str]
    vrf_in_id: NotRequired[int]
    vrf_out: NotRequired[str]
    vrf_out_id: NotRequired[int]
    timeout: NotRequired[bool]


class HopEntry(TypedDict):
    """Schema for a single traceroute hop."""

    probes: dict[ProbeNumber, ProbeEntry]


class TracerouteResult(TypedDict):
    """Schema for 'traceroute' parsed output."""

    destination_address: str
    destination_host: NotRequired[str]
    hops: dict[HopNumber, HopEntry]


def _responder(match: re.Match[str]) -> ProbeEntry:
    """Collect details shared by consecutive replies from one address."""
    entry: ProbeEntry = {"address": match["address"]}
    if host := match["host"]:
        entry["host"] = host
    if asn := match["asn"]:
        entry["as_number"] = asn
    if raw := match["labels"]:
        labels = [int(label) for label in raw.split("/")]
        exp = int(match["exp"])
        if len(labels) == 1:
            entry["mpls_label"] = {"label": labels[0], "exp": exp}
        else:
            entry["mpls_labels"] = labels
            entry["mpls_exp"] = exp
    return entry


def _parse_probes(text: str) -> dict[str, ProbeEntry]:
    """Parse one line, retaining the responder across RTTs."""
    probes: dict[str, ProbeEntry] = {}
    responder: ProbeEntry = {}
    while text:
        number = str(len(probes) + 1)
        if text.startswith("*"):
            probes[number] = {"timeout": True}
            text = text[1:].lstrip()
            continue

        if match := _RESPONDER_RE.match(text):
            responder = _responder(match)
            text = text[match.end() :].lstrip()
            if vrf := _VRF_RE.fullmatch(text):
                probes[number] = {
                    **responder,
                    "vrf_in": vrf[1],
                    "vrf_in_id": int(vrf[2]),
                    "vrf_out": vrf[3],
                    "vrf_out_id": int(vrf[4]),
                }
                break

        rtt = _PROBE_RTT_RE.match(text)
        if not responder or not rtt:
            # IOS can interleave other tokens with the probe results.
            text = text.partition(" ")[2].lstrip()
            continue
        probes[number] = {**responder, "rtt": float(rtt[1])}
        text = text[rtt.end() :].lstrip()
    return probes


def _parse_traceroute(output: str) -> TracerouteResult:
    """Append wrapped replies to the most recent hop."""
    header = _TRACE_HEADER_RE.search(output)
    if not header:
        msg = "No traceroute header found in output"
        raise ValueError(msg)

    hops: dict[str, HopEntry] = {}
    current: dict[str, ProbeEntry] | None = None
    for line in output[header.end() :].splitlines():
        stripped = line.strip()
        if hop := _HOP_LINE_RE.match(stripped):
            probes = _parse_probes(hop[2])
            if probes:
                current = probes
                hops[str(int(hop[1]))] = {"probes": current}
        elif current is not None and (stripped == "*" or _RESPONDER_RE.match(stripped)):
            for probe in _parse_probes(stripped).values():
                current[str(len(current) + 1)] = probe

    if not hops:
        msg = "No traceroute hops found in output"
        raise ValueError(msg)

    result: TracerouteResult = {
        "destination_address": header[2],
        "hops": hops,
    }

    if header[1] and header[1] != header[2]:
        result["destination_host"] = header[1]

    return result


@register(
    OS.CISCO_IOSXE,
    rf"traceroute(?: (?P<ip>{IPV4_ADDRESS}))?",
    doc_template="traceroute [<ip>]",
)
@register(OS.CISCO_IOS, "traceroute")
class TracerouteParser(BaseParser[TracerouteResult, "TracerouteResultWithNulls"]):
    """Parser for 'traceroute' command on IOS and IOS-XE.

    Example output::

        Type escape sequence to abort.
        Tracing the route to 10.0.0.1 (10.0.0.1)
        VRF info: (vrf in name/id, vrf out name/id)
          1 10.1.1.1 4 msec 4 msec 0 msec
          2 10.2.2.2 20 msec 16 msec 16 msec
          3 10.0.0.1 16 msec *  16 msec
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> TracerouteResult:
        """Parse 'traceroute' output into structured data."""
        return _parse_traceroute(output)
