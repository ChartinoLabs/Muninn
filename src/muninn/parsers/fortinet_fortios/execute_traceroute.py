"""Parse Fortinet FortiOS 'execute traceroute' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.fortinet_fortios._fortios_fields import insert, lines, match_row
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.execute_traceroute import (
        ExecuteTracerouteResultWithNulls,
    )

HopNumber = Annotated[str, SchemaDoc("Hop number.")]


class Hop(TypedDict):
    """Probe times in milliseconds, with an asterisk for each timeout."""

    address: NotRequired[str]
    probes_ms: list[float | str]


class ExecuteTracerouteResult(TypedDict):
    """Traceroute parameters and hops."""

    destination: str
    address: str
    max_hops: int
    probes_per_hop: int
    packet_bytes: int
    hops: dict[HopNumber, Hop]


_HEADER = (
    r"traceroute to (\S+) \((\S+)\), (\d+) hops max, "
    r"(\d+) probe packets per hop, (\d+) byte packets"
)
_PROBE = r"(?:\*|\d+(?:\.\d+)? ms)"


@register(OS.FORTINET_FORTIOS, "execute traceroute")
@register(
    OS.FORTINET_FORTIOS,
    r"execute traceroute (?P<destination>[^\s|]+)",
    doc_template="execute traceroute <destination>",
)
class ExecuteTracerouteParser(
    BaseParser[ExecuteTracerouteResult, "ExecuteTracerouteResultWithNulls"]
):
    """Parse 'execute traceroute'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ExecuteTracerouteResult:
        """Keep probe order and explicit timeouts at each hop."""
        rows = lines(output)
        if len(rows) < 2:
            raise ValueError(f"Incomplete traceroute: {rows}")
        target, address, hops, probes, size = match_row(_HEADER, rows[0]).groups()
        result = ExecuteTracerouteResult(
            destination=target,
            address=address,
            max_hops=int(hops),
            probes_per_hop=int(probes),
            packet_bytes=int(size),
            hops={},
        )
        for row in rows[1:]:
            index, host, samples = match_row(
                rf"(\d+)\s+(?:({IPV4_ADDRESS})\s+)?({_PROBE}(?:\s+{_PROBE})*)", row
            ).groups()
            hop = Hop(
                probes_ms=[
                    v if v == "*" else float(v[:-3])
                    for v in re.findall(_PROBE, samples)
                ]
            )
            if host:
                hop["address"] = host
            insert(result["hops"], index, hop, row)
        return result
