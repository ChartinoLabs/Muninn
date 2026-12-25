"""Parse IOS-XE show ip arp inspection log."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_NAME,
    IPV4_ADDRESS,
    MAC_ADDRESS,
)
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._lag import interface, present
from ._security import NUMBER, PLACEHOLDER
from ._switching_ports import port_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_arp_inspection_log import (
        ShowIpArpInspectionLogResultWithNulls,
    )


class InspectionEvent(TypedDict):
    """One event in the inspection log buffer."""

    interface: str
    vlan: NotRequired[str]
    sender_mac: NotRequired[str]
    sender_ip: NotRequired[str]
    num_packets: NotRequired[int]
    reason: NotRequired[str]
    time: NotRequired[str]


class ShowIpArpInspectionLogResult(TypedDict):
    """Buffer configuration and events in printed order."""

    total_log_buffer_size: NotRequired[int]
    syslog_rate_entries: NotRequired[int]
    syslog_rate_interval_seconds: NotRequired[int]
    smartlog: NotRequired[str]
    entries: list[InspectionEvent]


_EVENT = re.compile(
    rf"({INTERFACE_NAME})\s+{NUMBER}\s+(?:({MAC_ADDRESS})|{PLACEHOLDER})\s+"
    rf"(?:({IPV4_ADDRESS})|{PLACEHOLDER})\s+"
    rf"{NUMBER}\s+(\S+(?: \S+)*?)\s+(?:(\d+:\d+:\d+\s+.+)|{PLACEHOLDER})"
)
_HEADER = ("Interface", "Vlan", "Sender MAC", "Sender IP", "Num Pkts", "Reason", "Time")


def _event(row: re.Match[str]) -> InspectionEvent:
    event = InspectionEvent(interface=interface(row[1]))
    if row[2]:
        event["vlan"] = row[2]
    if row[3]:
        event["sender_mac"] = row[3]
    if row[4]:
        event["sender_ip"] = row[4]
    if row[5]:
        event["num_packets"] = int(row[5])
    if present(row[6]):
        event["reason"] = row[6]
    if row[7]:
        event["time"] = row[7]
    return event


@register(OS.CISCO_IOSXE, "show ip arp inspection log")
class ShowIpArpInspectionLogParser(
    BaseParser[ShowIpArpInspectionLogResult, "ShowIpArpInspectionLogResultWithNulls"]
):
    """Parse show ip arp inspection log."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ARP, ParserTag.SECURITY, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpArpInspectionLogResult:
        """Keep repeated events even when their timestamps match."""
        lines = cli_lines(output, aligned=True)
        if len(lines) < 4:
            raise ValueError(f"Incomplete ARP inspection log: {lines}")
        size = re.fullmatch(rf"Total Log Buffer Size\s*:\s*{NUMBER}", lines[0].strip())
        rate = re.fullmatch(
            rf"Syslog rate\s*:\s*{NUMBER} entries per {NUMBER} seconds\.",
            lines[1].strip(),
        )
        if not (size and rate):
            raise ValueError(f"Invalid ARP inspection log settings: {lines[:2]}")
        smartlog = re.fullmatch(r"Smartlog is (.+)", lines[2].strip())
        rows = port_rows(lines[3 if smartlog else 2 :], _HEADER, _EVENT)
        result = ShowIpArpInspectionLogResult(entries=[_event(row) for row in rows])
        if size[1]:
            result["total_log_buffer_size"] = int(size[1])
        if rate[1]:
            result["syslog_rate_entries"] = int(rate[1])
        if rate[2]:
            result["syslog_rate_interval_seconds"] = int(rate[2])
        if smartlog and present(smartlog[1]):
            result["smartlog"] = smartlog[1]
        return result
