"""Parser for 'show arp' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME,
    IPV4_ADDRESS,
    MAC_ADDRESS,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_arp import ShowArpResultWithNulls

ArpAddress = Annotated[str, SchemaDoc("IPv4 address in the ARP table.")]

_LOAD_RE = re.compile(
    r"Load for five secs:\s*(\d+)%/(\d+)%;"
    r"\s*one minute:\s*(\d+)%;\s*five minutes:\s*(\d+)%"
)
_TIME_SOURCE_RE = re.compile(r"Time source is (\S+),\s*(.+)")


class ArpEntry(TypedDict):
    """Schema for a single ARP entry."""

    protocol: NotRequired[str]
    hardware_addr: str
    type: str
    age: NotRequired[int]
    interface: NotRequired[str]


class ShowArpResult(TypedDict):
    """Schema for 'show arp' parsed output."""

    arp_entries: dict[ArpAddress, ArpEntry]
    load_five_sec: NotRequired[int]
    load_five_sec_interrupt: NotRequired[int]
    load_one_min: NotRequired[int]
    load_five_min: NotRequired[int]
    time_source: NotRequired[str]
    time: NotRequired[str]


@register(
    OS.CISCO_IOS,
    rf"show arp vrf (?P<vrf>{VRF_ARGUMENT}) "
    rf"(?!.*\|)(?P<interface_or_ip>{INTERFACE_ARGUMENT}|{IPV4_ADDRESS})",
    doc_template="show arp vrf <vrf> <interface-or-ip>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show arp vrf (?P<vrf>{VRF_ARGUMENT}) "
    rf"(?!.*\|)(?P<interface_or_ip>{INTERFACE_ARGUMENT}|{IPV4_ADDRESS})",
    doc_template="show arp vrf <vrf> <interface-or-ip>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show arp(?: (?P<interface_or_ip>{INTERFACE_NAME}|{IPV4_ADDRESS}))?",
    doc_template="show arp [<interface-or-ip>]",
)
@register(OS.CISCO_IOS, "show arp")
class ShowArpParser(BaseParser[ShowArpResult, "ShowArpResultWithNulls"]):
    """Parser for 'show arp' command.

    Example output:
        Protocol  Address          Age (min)  Hardware Addr   Type   Interface
        Internet  10.1.18.122             -   58bf.eaff.e5b6  ARPA   GigabitEthernet0/0
        Internet  10.1.18.1              45   0012.7fff.04d7  ARPA   GigabitEthernet0/0
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    _ARP_ENTRY_PATTERN = re.compile(
        r"^(?P<protocol>Internet)\s+"
        rf"(?P<address>{IPV4_ADDRESS})\s+"
        r"(?P<age>-|\d+)\s+"
        rf"(?P<hardware_addr>{MAC_ADDRESS}|Incomplete)\s+"
        r"(?P<type>\S+)"
        r"(?:\s+(?P<interface>\S+))?",
        re.IGNORECASE,
    )

    @classmethod
    def parse(cls, output: str) -> ShowArpResult:
        """Parse 'show arp' output.

        Args:
            output: Raw CLI output from 'show arp' command.

        Returns:
            Parsed ARP entries keyed by IP address.

        Raises:
            ValueError: If no ARP entries found.
        """
        result: ShowArpResult = {"arp_entries": {}}
        arp_entries = result["arp_entries"]

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            if load := _LOAD_RE.fullmatch(line):
                result["load_five_sec"] = int(load[1])
                result["load_five_sec_interrupt"] = int(load[2])
                result["load_one_min"] = int(load[3])
                result["load_five_min"] = int(load[4])
                continue
            if source := _TIME_SOURCE_RE.fullmatch(line):
                result["time_source"] = source[1]
                result["time"] = source[2]
                continue

            match = cls._ARP_ENTRY_PATTERN.match(line)
            if match:
                address = match.group("address")
                age_str = match.group("age")
                hardware_addr = match.group("hardware_addr")
                entry_type = match.group("type")
                interface = match.group("interface")

                entry: ArpEntry = {
                    "protocol": match.group("protocol"),
                    "hardware_addr": hardware_addr.lower()
                    if "." in hardware_addr
                    else hardware_addr,
                    "type": entry_type,
                }

                if age_str != "-":
                    entry["age"] = int(age_str)

                if interface:
                    entry["interface"] = canonical_interface_name(
                        interface, os=OS.CISCO_IOS
                    )

                arp_entries[address] = entry

        if not arp_entries:
            msg = "No ARP entries found in output"
            raise ValueError(msg)

        return result
