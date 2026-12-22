"""Parse IOS-XE show ip mfib."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import missing
from muninn.parsers.iosxe.show_ip_mroute_count import ForwardingCounts, parse_counts
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mfib import ShowIpMfibResultWithNulls

GroupRange = Annotated[str, SchemaDoc("Multicast group address or prefix.")]
SourceAddress = Annotated[
    str, SchemaDoc("Multicast source address or `*` for any source.")
]


class Item(TypedDict):
    """I/O flags, tunnel details and packet counters."""

    flags: NotRequired[list[str]]
    detail: NotRequired[str]
    cef_adjacency_mac: NotRequired[str]
    hw_packets: NotRequired[int]
    fs_packets: NotRequired[int]
    ps_packets: NotRequired[int]
    rate_pps: NotRequired[int | float]


class Entry(TypedDict):
    """MFIB state for a source and group."""

    flags: NotRequired[list[str]]
    flag_mask: NotRequired[str]
    oif_ic_count: NotRequired[int]
    oif_a_count: NotRequired[int]
    software: NotRequired[ForwardingCounts]
    hardware: NotRequired[ForwardingCounts]
    interfaces: NotRequired[dict[InterfaceName, Item]]


Groups = dict[GroupRange, dict[SourceAddress, Entry]]


class ShowIpMfibResult(TypedDict):
    """MFIB tables by VRF, group and source."""

    vrfs: dict[VrfName, Groups]


def _entry(groups: Groups, line: str) -> Entry:
    match = re.fullmatch(
        rf"\((\*|{IPV4_ADDRESS}),({IPV4_ADDRESS}(?:/\d+)?)\) Flags:(.*)", line
    )
    if not match:
        raise ValueError(f"Invalid MFIB entry: {line}")
    source, group, flags = match.groups()
    entry = Entry()
    if not missing(flags.strip()):
        entry["flags"] = flags.split()
    groups.setdefault(group, {})[source] = entry
    return entry


def _item(entry: Entry, line: str) -> Item:
    match = re.fullmatch(r"([^,\s]+)(?:, (.+))? Flags:(.*)", line)
    if not match:
        raise ValueError(f"Invalid MFIB interface: {line}")
    name, detail, flags = match.groups()
    item = Item()
    if not missing(flags.strip()):
        item["flags"] = flags.split()
    if detail and not missing(detail):
        item["detail"] = detail
    entry.setdefault("interfaces", {})[
        canonical_interface_name(name, os=OS.CISCO_IOSXE)
    ] = item
    return item


def _packets(item: Item | None, line: str) -> None:
    match = re.fullmatch(r"Pkts: (\S+)\s+Rate: (.+)", line)
    if not match or item is None:
        raise ValueError(f"Invalid MFIB packet counters: {line}")
    hw, fs, ps = match[1].split("/")
    if not missing(hw):
        item["hw_packets"] = int(hw)
    if not missing(fs):
        item["fs_packets"] = int(fs)
    if not missing(ps):
        item["ps_packets"] = int(ps)
    if missing(match[2]):
        return
    rate = re.fullmatch(r"(\d+(?:\.\d+)?)\s+pps", match[2])
    if not rate:
        raise ValueError(f"Invalid MFIB rate: {line}")
    item["rate_pps"] = float(rate[1]) if "." in rate[1] else int(rate[1])


def _counters(entry: Entry, item: Item | None, line: str) -> None:
    if line.startswith(("SW Forwarding:", "HW Forwarding:")):
        counts = parse_counts(line.split(":", 1)[1].strip())
        if counts:
            if line.startswith("SW"):
                entry["software"] = counts
            else:
                entry["hardware"] = counts
    elif re.match(r"0x\w+\s+OIF-", line):
        match = re.fullmatch(r"(0x\w+)\s+OIF-IC count: (\d+), OIF-A count: (\d+)", line)
        if not match:
            raise ValueError(f"Invalid OIF counts: {line}")
        entry.update(
            flag_mask=match[1], oif_ic_count=int(match[2]), oif_a_count=int(match[3])
        )
    elif line.startswith("Pkts:"):
        _packets(item, line)
    elif line.startswith("CEF: Adjacency with MAC:"):
        match = re.fullmatch(r"CEF: Adjacency with MAC: (\S+)", line)
        if item is None or not match:
            raise ValueError(f"Invalid MFIB adjacency: {line}")
        item["cef_adjacency_mac"] = match[1]


@register(OS.CISCO_IOSXE, "show ip mfib")
@register(OS.CISCO_IOSXE, r"show ip mfib vrf (?P<vrf>\S+)")
@register(
    OS.CISCO_IOSXE,
    rf"show ip mfib (?P<group>{IPV4_ADDRESS}) (?P<source>{IPV4_ADDRESS})",
)
class ShowIpMfibParser(BaseParser[ShowIpMfibResult, "ShowIpMfibResultWithNulls"]):
    """Parse show ip mfib."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMfibResult:
        """Extract show ip mfib data."""
        vrfs: dict[str, Groups] = {}
        groups = entry = item = None
        for raw in output.splitlines():
            line = raw.strip()
            if re.fullmatch(r"VRF \S+", line) or line == "Default":
                groups = vrfs.setdefault(line.removeprefix("VRF "), {})
                entry = item = None
            elif re.match(r"\((?:\*|\d+\.|[^)]*\) Flags:)", line):
                if groups is None:
                    raise ValueError("MFIB entry without table")
                entry = _entry(groups, line)
                item = None
            elif entry is not None:
                if re.match(r"[A-Za-z-]+\d[^,\s]*(?:, .+)? Flags:", line):
                    item = _item(entry, line)
                else:
                    _counters(entry, item, line)
        if not any(vrfs.values()):
            raise ValueError("No MFIB entries found")
        return {"vrfs": vrfs}
