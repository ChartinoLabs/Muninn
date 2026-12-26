"""IOS-XR HSRP transitions and packet counters."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_hsrp_statistics import ResultWithNulls

State = Annotated[str, SchemaDoc("HSRP state entered.")]
PacketCounter = Annotated[str, SchemaDoc("Packet type or invalid packet reason.")]


class Packets(TypedDict, total=False):
    """Reported total and breakdown."""

    total: int
    counters: dict[PacketCounter, int]


class Result(TypedDict, total=False):
    """Protocol and packet statistics."""

    transitions: dict[State, int]
    packets_sent: Packets
    valid_packets_received: Packets
    invalid_packets_received: Packets


def _counters(lines: Lines, prefix: str) -> dict[str, int]:
    counters = {}
    while lines.indent:
        m = lines.require(rf"{prefix}([^:]+):\s+{NUMBER}")
        check_new(counters, m[1], m[0])
        if m[2].isdigit():
            counters[m[1]] = int(m[2])
    return counters


@register(OS.CISCO_IOSXR, "show hsrp statistics")
class ShowHsrpStatisticsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read HSRP transitions and packet counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the CLI output."""
        lines = Lines(output)
        result: Result = {}
        if lines.take("Protocol:"):
            if transitions := _counters(lines, "Transitions to "):
                result["transitions"] = transitions
        for label, key in (
            ("Packets Sent", "packets_sent"),
            ("Valid Packets Received", "valid_packets_received"),
            ("Invalid Packets Received", "invalid_packets_received"),
        ):
            if m := lines.take(rf"{label}:\s+{NUMBER}"):
                packets: Packets = {}
                if m[1].isdigit():
                    packets["total"] = int(m[1])
                if counters := _counters(lines, ""):
                    packets["counters"] = counters
                if packets:
                    cast(dict[str, object], result)[key] = packets
        if lines.line or not result:
            raise ValueError(lines.line or "Missing HSRP counters")
        return result
