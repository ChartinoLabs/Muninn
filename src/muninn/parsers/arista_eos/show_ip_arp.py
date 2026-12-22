"""Parser for 'show ip arp' command on Arista EOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_ip_arp import ShowIpArpResultWithNulls

ArpAddress = Annotated[str, SchemaDoc("IPv4 address in the ARP table.")]


class ArpEntry(TypedDict):
    """Schema for a single ARP entry."""

    mac_address: str
    age: str
    virtual_interface: NotRequired[str]
    physical_interface: NotRequired[str]


class ShowIpArpResult(TypedDict):
    """Schema for 'show ip arp' parsed output on Arista EOS."""

    arp_entries: dict[ArpAddress, ArpEntry]


@register(OS.ARISTA_EOS, "show ip arp")
class ShowIpArpParser(BaseParser[ShowIpArpResult, "ShowIpArpResultWithNulls"]):
    """Parser for 'show ip arp' command on Arista EOS.

    Parses ARP table entries showing IP to MAC address mappings.
    Supports output with and without VRF headers, and both
    ``Age (min)`` and ``Age (sec)`` column formats.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    # VRF header line, e.g. "VRF: MGMT" or "VRF: default"
    _VRF_HEADER = re.compile(r"^VRF:\s+\S+")

    # ARP entry line.  The interface column may contain a comma-separated
    # qualifier (e.g. "Vlan101, Port-Channel2" or "Vlan1, not learned"),
    # so we capture everything after the MAC address.
    #
    # Examples:
    #   172.25.0.2           0 004c.6211.021e Vlan101, Port-Channel2
    #   10.1.1.1       0:00:00 004c.6211.113e Vlan1
    #   10.10.1.1          N/A 0002.00ff.0001 Vlan1, not learned
    _ARP_ENTRY_PATTERN = re.compile(
        rf"^(?P<address>{IPV4_ADDRESS})\s+"
        r"(?P<age>N/A|\d+(?::\d{2}:\d{2})?)\s+"
        rf"(?P<mac_address>{MAC_ADDRESS})\s+"
        r"(?P<interface>.+)$"
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpArpResult:
        """Parse 'show ip arp' output on Arista EOS.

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
                age = match.group("age")
                mac_address = match.group("mac_address").lower()
                raw_interface = match.group("interface").strip()

                entry: ArpEntry = {
                    "mac_address": mac_address,
                    "age": age,
                }

                # Arista EOS shows "Vlan101, Port-Channel2" when the ARP
                # entry lives on an SVI with a known physical egress port.
                # Split into virtual_interface + physical_interface.
                # "Vlan1, not learned" means no physical egress is known.
                if ", " in raw_interface:
                    virtual, qualifier = raw_interface.split(", ", 1)
                    entry["virtual_interface"] = canonical_interface_name(
                        virtual, os=OS.ARISTA_EOS
                    )
                    if qualifier != "not learned":
                        entry["physical_interface"] = canonical_interface_name(
                            qualifier, os=OS.ARISTA_EOS
                        )
                elif raw_interface.startswith("Vlan"):
                    entry["virtual_interface"] = canonical_interface_name(
                        raw_interface, os=OS.ARISTA_EOS
                    )
                else:
                    entry["physical_interface"] = canonical_interface_name(
                        raw_interface, os=OS.ARISTA_EOS
                    )

                arp_entries[address] = entry

        if not arp_entries:
            msg = "No ARP entries found in output"
            raise ValueError(msg)

        return {"arp_entries": arp_entries}
