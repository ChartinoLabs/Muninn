"""Parse Junos 'traceroute <address> no-resolve' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.juniper_junos._output import (
    insert,
    match_row,
    output_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.traceroute_no_resolve import (
        TracerouteNoResolveResultWithNulls,
    )


HopNumber = Annotated[str, SchemaDoc("Hop number printed by traceroute.")]


class Probe(TypedDict):
    """Response time or timeout, including any send error."""

    time_ms: NotRequired[float]
    timed_out: NotRequired[bool]
    sendto_error: NotRequired[str]
    write_address: NotRequired[str]
    write_chars: NotRequired[int]
    return_code: NotRequired[int]


class Hop(TypedDict):
    """Responder and ordered probes at one hop."""

    hostname: NotRequired[str]
    address: NotRequired[str]
    probes: list[Probe]


class TracerouteNoResolveResult(TypedDict):
    """Trace parameters and per-hop responses."""

    destination: str
    destination_address: str
    max_hops: int
    packet_bytes: int
    hops: dict[HopNumber, Hop]


_HEADER = re.compile(
    r"traceroute to (\S+) \((\S+)\), (\d+) hops max, (\d+) byte packets"
)
_WRITE = re.compile(r"traceroute: wrote (\S+) (\d+) chars, ret=(-?\d+)")
_TIMES = re.compile(r"(?:(\S+)\s+)?(\S+)\s+(\d+\.\d+\s+ms(?:\s+(?:\*|\d+\.\d+\s+ms))*)")


def _responses(hop: Hop, line: str) -> None:
    row = match_row(_TIMES, line)
    if "address" in hop:
        raise ValueError(f"Duplicate response row: {line}")
    if row[1]:
        hop["hostname"] = row[1]
    hop["address"] = row[2]
    for value in re.findall(r"\*|\d+\.\d+", row[3]):
        if value == "*":
            _timeout(hop)
        else:
            hop["probes"].append(Probe(time_ms=float(value)))


def _timeout(hop: Hop) -> None:
    # A write diagnostic precedes the star for the same probe.
    probes = hop["probes"]
    if probes and "return_code" in probes[-1] and "timed_out" not in probes[-1]:
        probes[-1]["timed_out"] = True
    else:
        probes.append(Probe(timed_out=True))


def _hops(lines: list[str]) -> dict[str, Hop]:
    hops: dict[str, Hop] = {}
    hop = None
    error = None
    for line in lines:
        if number := re.fullmatch(r"(\d+)\s+(.+)", line):
            hop = Hop(probes=[])
            insert(hops, number[1], hop, line)
            line = number[2]
        while line.startswith("*") and hop is not None:
            _timeout(hop)
            line = line[1:].lstrip()
        if not line:
            continue
        if send := re.fullmatch(r"traceroute: sendto: (.+)", line):
            if error:
                raise ValueError(f"Unmatched send error: {error}")
            error = send[1]
        elif hop is None:
            raise ValueError(f"Missing hop number: {line}")
        elif error:
            row = match_row(_WRITE, line)
            hop["probes"].append(
                Probe(
                    sendto_error=error,
                    write_address=row[1],
                    write_chars=int(row[2]),
                    return_code=int(row[3]),
                )
            )
            error = None
        else:
            _responses(hop, line)
    if error or not hops:
        raise ValueError(f"Incomplete traceroute: {lines[-1:]}")
    return hops


@register(
    OS.JUNIPER_JUNOS,
    r"traceroute (?P<address>[^\s|]+) no-resolve",
    doc_template="traceroute <address> no-resolve",
)
class TracerouteNoResolveParser(
    BaseParser[TracerouteNoResolveResult, "TracerouteNoResolveResultWithNulls"]
):
    """Parse Junos traceroute without name resolution."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> TracerouteNoResolveResult:
        """Read the target and each numbered hop."""
        lines = output_lines(output, r"traceroute \S+ no-resolve")
        header = match_row(_HEADER, lines[0])
        return TracerouteNoResolveResult(
            destination=header[1],
            destination_address=header[2],
            max_hops=int(header[3]),
            packet_bytes=int(header[4]),
            hops=_hops(lines[1:]),
        )
