"""Parse IOS-XE 'show lldp traffic' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, counter_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lldp_traffic import ShowLldpTrafficResultWithNulls


class ShowLldpTrafficResult(TypedDict, total=False):
    """LLDP traffic statistics."""

    total_frames_out: int
    total_entries_aged: int
    total_frames_in: int
    total_frames_received_in_error: int
    total_frames_discarded: int
    total_tlvs_discarded: int
    total_tlvs_unrecognized: int


_COUNTERS = {
    "Total frames out": "total_frames_out",
    "Total entries aged": "total_entries_aged",
    "Total frames in": "total_frames_in",
    "Total frames received in error": "total_frames_received_in_error",
    "Total frames discarded": "total_frames_discarded",
    "Total TLVs discarded": "total_tlvs_discarded",
    "Total TLVs unrecognized": "total_tlvs_unrecognized",
}


@register(OS.CISCO_IOSXE, "show lldp traffic")
class ShowLldpTrafficParser(
    BaseParser[ShowLldpTrafficResult, "ShowLldpTrafficResultWithNulls"]
):
    """Parse 'show lldp traffic'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpTrafficResult:
        """Read LLDP traffic statistics."""
        lines = cli_lines(output)
        if lines and lines[0] == "LLDP traffic statistics:":
            lines.pop(0)
        return cast(ShowLldpTrafficResult, counter_fields(lines, _COUNTERS))
