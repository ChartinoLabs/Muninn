"""Parse 'show lldp traffic' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_lldp_traffic import ShowLldpTrafficResultWithNulls


class ShowLldpTrafficResult(TypedDict, total=False):
    """LLDP traffic statistics."""

    frames_transmitted: int
    entries_aged: int
    frames_received: int
    frames_received_in_error: int
    frames_discarded: int
    unrecognized_tlvs: int
    flap_count: int


_COUNTERS = {
    "Total frames transmitted": "frames_transmitted",
    "Total entries aged": "entries_aged",
    "Total frames received": "frames_received",
    "Total frames received in error": "frames_received_in_error",
    "Total frames discarded": "frames_discarded",
    "Total unrecognized TLVs": "unrecognized_tlvs",
    "Total flap count": "flap_count",
}


@register(OS.CISCO_NXOS, "show lldp traffic")
class ShowLldpTrafficParser(
    BaseParser[ShowLldpTrafficResult, "ShowLldpTrafficResultWithNulls"]
):
    """Read LLDP traffic and error counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpTrafficResult:
        """Parse 'show lldp traffic' output."""
        result: dict[str, int] = {}
        for line in lines(output, "show lldp traffic"):
            if line == "LLDP traffic statistics:":
                continue
            label, sep, value = line.partition(":")
            if label not in _COUNTERS or not sep:
                raise ValueError(f"Invalid LLDP traffic counter: {line}")
            for key, count in counts(
                (_COUNTERS[label],), [value.strip()], line
            ).items():
                insert(result, key, count, line)
        if not result:
            raise ValueError("Incomplete LLDP traffic statistics")
        return cast(ShowLldpTrafficResult, result)
