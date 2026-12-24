"""Parser for 'show ip arp' command on IOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    IPV4_ADDRESS,
    MAC_ADDRESS,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_ip_arp import ShowIpArpResultWithNulls

ArpAddress = Annotated[str, SchemaDoc("IPv4 address in the ARP table.")]


class ArpEntry(TypedDict):
    """Schema for a single ARP entry."""

    hardware_addr: NotRequired[str]
    incomplete: NotRequired[bool]
    type: str
    age: NotRequired[int]
    interface: NotRequired[str]


class ShowIpArpResult(TypedDict):
    """Schema for 'show ip arp' parsed output."""

    arp_entries: dict[ArpAddress, ArpEntry]


@register(OS.CISCO_IOS, rf"show ip arp (?P<address>{IPV4_ADDRESS})")
@register(OS.CISCO_IOS, rf"show ip arp (?P<interface>{INTERFACE_ARGUMENT})")
@register(
    OS.CISCO_IOS, rf"show ip arp vrf (?P<vrf>[^\s*]+) (?P<address>{IPV4_ADDRESS})"
)
@register(OS.CISCO_IOSXE, rf"show ip arp (?P<address>{IPV4_ADDRESS})")
@register(OS.CISCO_IOSXE, rf"show ip arp (?P<interface>{INTERFACE_ARGUMENT})")
@register(
    OS.CISCO_IOSXE, rf"show ip arp vrf (?P<vrf>[^\s*]+) (?P<address>{IPV4_ADDRESS})"
)
@register(OS.CISCO_IOS, "show ip arp")
@register(OS.CISCO_IOSXE, "show ip arp")
@register(OS.CISCO_IOSXE, r"show ip arp vrf (?P<vrf>[^\s*]+)")
class ShowIpArpParser(BaseParser[ShowIpArpResult, "ShowIpArpResultWithNulls"]):
    """Parser for 'show ip arp' command.

    Parses ARP table entries showing IP to MAC address mappings.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    # Pattern for ARP table entries
    # Protocol  Address          Age (min)  Hardware Addr   Type   Interface
    # Internet  10.1.8.1               79   0012.7fff.04d7  ARPA   FastEthernet0
    _ARP_ENTRY_PATTERN = re.compile(
        r"^Internet\s+"
        rf"(?P<address>{IPV4_ADDRESS})\s+"
        r"(?P<age>-|\d+)\s+"
        rf"(?P<hardware_addr>{MAC_ADDRESS}|Incomplete)\s+"
        r"(?P<type>\S+)"
        r"(?:\s+(?P<interface>\S+))?",
        re.IGNORECASE,
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpArpResult:
        """Parse 'show ip arp' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed ARP entries keyed by IP address.

        Raises:
            ValueError: If no ARP entries found.
        """
        arp_entries: dict[str, ArpEntry] = {}

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            match = cls._ARP_ENTRY_PATTERN.match(line)
            if match:
                address = match.group("address")
                age_str = match.group("age")
                hardware_addr = match.group("hardware_addr").lower()
                entry_type = match.group("type")
                interface = match.group("interface")

                entry: ArpEntry = {"type": entry_type}
                if hardware_addr == "incomplete":
                    entry["incomplete"] = True
                else:
                    entry["hardware_addr"] = hardware_addr

                # Add age only if not "-" (local entry)
                if age_str != "-":
                    entry["age"] = int(age_str)

                if interface:
                    entry["interface"] = interface

                arp_entries[address] = entry

        if not arp_entries:
            msg = "No ARP entries found in output"
            raise ValueError(msg)

        return ShowIpArpResult(arp_entries=arp_entries)
