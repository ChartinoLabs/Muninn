"""Parser for 'show arp' command on Cisco ASA and FTD."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_arp import (
        ShowArpResultWithNulls,
        ShowAsaArpResultWithNulls,
    )

ArpAddress = Annotated[str, SchemaDoc("IPv4 address in the ARP table.")]


class ArpEntry(TypedDict):
    """Schema for a single ARP entry."""

    interface: str
    mac_address: str
    age: int


class ShowArpResult(TypedDict):
    """Schema for 'show arp' parsed output keyed by IP address."""

    arp_entries: dict[ArpAddress, ArpEntry]


class AsaArpEntry(TypedDict):
    """Schema for a single ARP entry."""

    mac_address: str
    age: NotRequired[int]
    flag: NotRequired[str]


class ShowAsaArpResult(TypedDict):
    """Bindings by IP address and interface."""

    arp_entries: dict[ArpAddress, dict[InterfaceName, list[AsaArpEntry]]]


_ARP_ENTRY_PATTERN = re.compile(
    r"^\s*(?P<interface>\S+)\s+"
    rf"(?P<address>{IPV4_ADDRESS}(?:/\d+)?)\s+"
    rf"(?P<mac_address>{MAC_ADDRESS})(?:\s+(?P<age>\S+))?\s*$"
)


def _observation(m: re.Match[str]) -> AsaArpEntry:
    entry = AsaArpEntry(mac_address=m["mac_address"].lower())
    age = m["age"]
    if age and age.isdecimal():
        entry["age"] = int(age)
    elif age and not is_placeholder(age):
        entry["flag"] = age
    return entry


def _read_arp(output: str, os: OS) -> dict:
    """Keep the original FTD numeric rows and ASA's per-interface bindings."""
    entries: dict = {}
    for line in cli_lines(output) if os is OS.CISCO_ASA else output.splitlines():
        m = _ARP_ENTRY_PATTERN.fullmatch(line)
        if os is OS.CISCO_FTD:
            if m and "/" not in m["address"] and (m["age"] or "").isdecimal():
                entries[m["address"]] = ArpEntry(
                    interface=m["interface"],
                    mac_address=m["mac_address"].lower(),
                    age=int(m["age"]),
                )
            continue
        if not m:
            raise ValueError(f"Invalid ARP entry: {line}")
        bindings = entries.setdefault(m["address"], {})
        interface = canonical_interface_name(m["interface"], os=os)
        observations = bindings.setdefault(interface, [])
        entry = _observation(m)
        if entry in observations:
            raise ValueError(f"Repeated ARP entry: {line}")
        observations.append(entry)
    if not entries:
        raise ValueError("No ARP entries found in output")
    return {"arp_entries": entries}


@register(OS.CISCO_FTD, "show arp")
class ShowArpParser(BaseParser[ShowArpResult, "ShowArpResultWithNulls"]):
    """FTD ARP bindings with numeric ages."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpResult:
        """Keep FTD's required age and unique address schema."""
        return cast(ShowArpResult, _read_arp(output, cls.os))


@register(OS.CISCO_ASA, "show arp")
class ShowAsaArpParser(BaseParser[ShowAsaArpResult, "ShowAsaArpResultWithNulls"]):
    """ASA ARP bindings including alias entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowAsaArpResult:
        """Return all ASA bindings."""
        return cast(ShowAsaArpResult, _read_arp(output, cls.os))
