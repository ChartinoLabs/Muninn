"""Parse show wireless mobility ap-list on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.parsers.iosxe._wireless import ApName, aligned_row, fields, heading, table
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_mobility_ap_list import (
        ShowWirelessMobilityApListResultWithNulls,
    )


class MobilityAp(TypedDict):
    """AP identity and controller information."""

    ap_radio_mac: NotRequired[str]
    controller_ip: NotRequired[str]
    learnt_from: NotRequired[str]


class ShowWirelessMobilityApListResult(TypedDict):
    """Mobility AP list by AP name."""

    aps: dict[ApName, MobilityAp]


_ROW = (
    rf"(\S+)\s+(?P<ap_radio_mac>{MAC_ADDRESS}|{MISSING})\s+"
    rf"(?P<controller_ip>{IP_ADDRESS}|{MISSING})\s+(?P<learnt_from>.+)"
)


@register(OS.CISCO_IOSXE, "show wireless mobility ap-list")
class ShowWirelessMobilityApListParser(
    BaseParser[
        ShowWirelessMobilityApListResult, "ShowWirelessMobilityApListResultWithNulls"
    ]
):
    """Parse show wireless mobility ap-list."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessMobilityApListResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        columns = lines.next_line
        header = heading(lines, "AP name AP radio MAC Controller IP Learnt from")
        aps: dict[str, MobilityAp] = {}
        for line in table(lines, header):
            row = aligned_row(_ROW, line, columns, "AP radio", "Controller", "Learnt")
            add(aps, row[1], cast(MobilityAp, fields(row)), line)
        return ShowWirelessMobilityApListResult(aps=aps)
