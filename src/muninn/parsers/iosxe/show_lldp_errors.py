"""Parse IOS-XE 'show lldp errors' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, counter_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lldp_errors import ShowLldpErrorsResultWithNulls


class ShowLldpErrorsResult(TypedDict, total=False):
    """LLDP errors/overflows."""

    total_memory_allocation_failures: int
    total_encapsulation_failures: int
    total_input_queue_overflows: int
    total_table_overflows: int


_COUNTERS = {
    "Total memory allocation failures": "total_memory_allocation_failures",
    "Total encapsulation failures": "total_encapsulation_failures",
    "Total input queue overflows": "total_input_queue_overflows",
    "Total table overflows": "total_table_overflows",
}


@register(OS.CISCO_IOSXE, "show lldp errors")
class ShowLldpErrorsParser(
    BaseParser[ShowLldpErrorsResult, "ShowLldpErrorsResultWithNulls"]
):
    """Parse 'show lldp errors'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpErrorsResult:
        """Read LLDP errors/overflows."""
        lines = cli_lines(output)
        if lines and lines[0] == "LLDP errors/overflows:":
            lines.pop(0)
        return cast(ShowLldpErrorsResult, counter_fields(lines, _COUNTERS))
