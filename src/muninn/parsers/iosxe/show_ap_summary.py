"""Parse show ap summary on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.parsers.iosxe._wireless import (
    WORDS,
    ApName,
    aligned_row,
    fields,
    heading,
    read_count,
    table,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_summary import ShowApSummaryResultWithNulls


class AccessPoint(TypedDict):
    """AP identifiers, registration, and location."""

    slots: NotRequired[int]
    ap_model: NotRequired[str]
    ethernet_mac: NotRequired[str]
    radio_mac: NotRequired[str]
    location: NotRequired[str]
    country: NotRequired[str]
    regulatory_domain: NotRequired[str]
    ip_address: NotRequired[str]
    state: NotRequired[str]


class ShowApSummaryResult(TypedDict):
    """Reported total and APs keyed by name."""

    number_of_aps: NotRequired[int]
    aps: dict[ApName, AccessPoint]


_COLUMNS = "AP Name Slots AP Model Ethernet MAC Radio MAC "
_OLD = _COLUMNS + "Location Country IP Address State"
_NEW = _COLUMNS + "CC RD IP Address State Location"
_PREFIX = (
    rf"(\S+)\s+(?P<slots>{NUMBER})\s+(?P<ap_model>{CELL})\s+"
    rf"(?P<ethernet_mac>{MAC_ADDRESS}|{MISSING})\s+"
    rf"(?P<radio_mac>{MAC_ADDRESS}|{MISSING})\s+"
)
_ADDRESS = rf"(?P<ip_address>{IP_ADDRESS}|{MISSING})\s+(?P<state>{CELL})"
_COUNTRY_FIRST = (
    rf"(?P<country>{CELL})\s+(?P<regulatory_domain>{CELL})\s+"
    + _ADDRESS
    + r"(?:\s+(?P<location>.+))?"
)
_LOCATION_FIRST = rf"(?:(?P<location>.+?)\s+)?(?P<country>{CELL})\s+" + _ADDRESS


@register(OS.CISCO_IOS, "show ap summary")
@register(OS.CISCO_IOSXE, "show ap summary")
class ShowApSummaryParser(
    BaseParser[ShowApSummaryResult, "ShowApSummaryResultWithNulls"]
):
    """Parse show ap summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        count = read_count(lines, "Number of APs")
        if lines.take("CC = Country Code"):
            lines.expect("RD = Regulatory Domain")
        columns = lines.next_line
        header = heading(lines, _OLD, _NEW)
        pattern = _PREFIX + (_COUNTRY_FIRST if header == _NEW else _LOCATION_FIRST)
        aps: dict[str, AccessPoint] = {}
        for line in table(lines, header, count):
            row = aligned_row(
                pattern,
                line,
                columns,
                "Slots",
                "AP Model",
                "Ethernet MAC",
                "Radio MAC",
                *("CC", "RD", "IP Address", "State", "Location")
                if header == _NEW
                else ("Location", "Country", "IP Address", "State"),
                token_pattern=rf"(?<=  ){WORDS}$|{CELL}" if header == _NEW else WORDS,
            )
            add(aps, row[1], cast(AccessPoint, fields(row, "slots")), line)
        result = ShowApSummaryResult(aps=aps)
        if count is not None:
            result["number_of_aps"] = count
        return result
