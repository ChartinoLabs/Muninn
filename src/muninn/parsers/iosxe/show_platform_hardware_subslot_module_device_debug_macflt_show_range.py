"""Parse IOS-XE MAC filter ranges."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SequenceNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, cli_lines, is_placeholder
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_subslot_module_device_debug_macflt_show_range import (  # noqa: E501
        ShowMacfltRangeResultWithNulls,
    )


class Filter(TypedDict):
    """TCAM rule and MAC filter."""

    tcam_rule: NotRequired[str]
    mac: str
    macmask: str
    interface: NotRequired[str]


class ShowMacfltRangeResult(TypedDict):
    """Filter rules by index and the reported total."""

    entries: dict[SequenceNumber, Filter]
    total_entries: NotRequired[int]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware subslot (?P<subslot>\S+) module device "
    r'"debug macflt show_range (?P<start>\d+) (?P<end>\d+)"',
    doc_template=(
        'show platform hardware subslot <subslot> module device "debug '
        'macflt show_range <start> <end>"'
    ),
)
class ShowMacfltRangeParser(
    BaseParser[ShowMacfltRangeResult, "ShowMacfltRangeResultWithNulls"]
):
    """Parse MAC filter ranges."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacfltRangeResult:
        """Read MAC filter ranges."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowMacfltRangeResult(entries={})
        while lines.next_line.startswith("Idx:"):
            row = lines.expect(
                rf"Idx:\s*(\d+):\s*tcam-rule:{NUMBER}\s+mac-({MAC_ADDRESS_COLON})"
                rf"\s+macmask-({MAC_ADDRESS_COLON})\s+intf-(\S*)"
            )
            entry = Filter(mac=row[3], macmask=row[4])
            if row[2]:
                entry["tcam_rule"] = row[2]
            if not is_placeholder(row[5]):
                entry["interface"] = canonical_interface_name(row[5], os=OS.CISCO_IOSXE)
            add(result["entries"], row[1], entry, row[0])
        total = lines.expect(rf"Total eneries:\s*{NUMBER}")
        if total[1]:
            result["total_entries"] = int(total[1])
        lines.finish()
        return result
