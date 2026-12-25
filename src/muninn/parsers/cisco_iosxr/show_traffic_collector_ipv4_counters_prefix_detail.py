"""Parse IOS-XR show traffic-collector ipv4 counters prefix <prefix> detail."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_traffic_collector_ipv4_counters_prefix_detail import (  # noqa: E501
        ResultWithNulls,
    )


StartTime = Annotated[str, SchemaDoc("Collection interval start time (HH:MM).")]


class Interval(TypedDict):
    """Traffic counted during one collection interval."""

    end_time: str
    packets: NotRequired[int]
    bytes: NotRequired[int]


class Counters(TypedDict):
    """Average rates and the history of counters."""

    collection_intervals: NotRequired[int]
    packet_rate_pps: NotRequired[int]
    byte_rate_bps: NotRequired[
        Annotated[int, SchemaDoc("Byte rate in bytes per second (Bps).")]
    ]
    history: NotRequired[dict[StartTime, Interval]]


class Entry(TypedDict, total=False):
    """Label, state, and counter sections for an IPv4 prefix."""

    label: int
    state: str
    base: Counters
    tm_counters: Counters


class Result(TypedDict):
    """Traffic collector counters by prefix."""

    prefixes: dict[Prefix, Entry]


def _counters(lines: Lines) -> Counters:
    average = lines.require(rf"Average over the last {NUMBER} collection intervals:")
    rate = lines.require(rf"Packet rate: {NUMBER} pps, Byte rate: {NUMBER} Bps")
    entry = Counters(
        **numbers(
            collection_intervals=average[1],
            packet_rate_pps=rate[1],
            byte_rate_bps=rate[2],
        ),
    )
    if lines.take("History of counters:"):
        history: dict[str, Interval] = {}
        while row := lines.take(
            rf"(\d\d:\d\d) - (\d\d:\d\d): Packets {NUMBER}, Bytes: {NUMBER}"
        ):
            check_new(history, row[1], row[0])
            history[row[1]] = Interval(
                end_time=row[2], **numbers(packets=row[3], bytes=row[4])
            )
        if not history:
            raise ValueError(lines.line or "Missing counter history")
        entry["history"] = history
    return entry


@register(
    OS.CISCO_IOSXR,
    rf"show traffic-collector ipv4 counters prefix (?P<prefix>{IPV4_PREFIX}) detail",
    doc_template="show traffic-collector ipv4 counters prefix <prefix> detail",
)
class ShowTrafficCollectorIpv4CountersPrefixDetailParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read show traffic-collector ipv4 counters prefix <prefix> detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(prefixes={})
        while lines.line:
            row = lines.require(
                rf"Prefix: ({IPV4_PREFIX})\s+Label: {NUMBER} State: (.+)"
            )
            check_new(result["prefixes"], row[1], row[0])
            entry = result["prefixes"][row[1]] = Entry(**numbers(label=row[2]))
            if not placeholder(row[3]):
                entry["state"] = row[3]
            if lines.take("Base:"):
                entry["base"] = _counters(lines)
            if lines.take("TM Counters:"):
                entry["tm_counters"] = _counters(lines)
        if not result["prefixes"]:
            raise ValueError("Missing traffic collector prefixes")
        return result
