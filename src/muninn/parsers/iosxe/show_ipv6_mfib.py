"""Parse IOS-XE IPv6 MFIB entries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, read_fields, unset
from muninn.parsers.iosxe.show_ip_mfib import (
    GroupRange,
    Item as MfibItem,
    SourceAddress,
)
from muninn.parsers.iosxe.show_ip_mroute_count import ForwardingCounts, parse_counts
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mfib import ShowIpv6MfibResultWithNulls

_IPV6 = r"[\da-fA-F.]*:[\da-fA-F:.]+"
_ADDRESS = rf"(?:{IPV4_ADDRESS}|{_IPV6})"
NextHopAddress = Annotated[str, SchemaDoc("Next-hop IP address.")]


class Path(MfibItem):
    """I/O flags, tunnel details and packet counters."""

    cef_oce: NotRequired[str]


class Item(Path):
    """Per-interface data or paths keyed by next-hop address."""

    next_hops: NotRequired[dict[NextHopAddress, Path]]


class Forwarding(TypedDict, total=False):
    """Software and hardware forwarding counters."""

    software: ForwardingCounts
    hardware: ForwardingCounts


class Entry(Forwarding):
    """MFIB state for a source and group."""

    flags: NotRequired[list[str]]
    flag_mask: NotRequired[str]
    oif_ic_count: NotRequired[int]
    oif_a_count: NotRequired[int]
    interfaces: NotRequired[dict[InterfaceName, Item]]


Groups = dict[GroupRange, dict[SourceAddress, Entry]]


class ShowIpv6MfibResult(TypedDict):
    """MFIB tables by VRF, group and source."""

    vrfs: NotRequired[dict[VrfName, Groups]]
    groups: NotRequired[Groups]


def _entry(groups: Groups, line: str) -> Entry:
    match = re.fullmatch(rf"\((\*|{_IPV6}),\s*({_IPV6}(?:/\d+)?)\) Flags:(.*)", line)
    if not match:
        raise ValueError(f"Invalid MFIB entry: {line}")
    source, group, flags = match.groups()
    entry = Entry()
    if not unset(flags.strip()):
        entry["flags"] = flags.split()
    sources = groups.setdefault(group, {})
    if source in sources:
        raise ValueError(f"Duplicate MFIB entry: {line}")
    sources[source] = entry
    return entry


def _item(entry: Entry, line: str) -> Path:
    match = re.fullmatch(r"([A-Za-z][\w-]*\d(?:[/.:]\d+)*)(?:, (.+))? Flags:(.*)", line)
    if not match:
        raise ValueError(f"Invalid MFIB interface: {line}")
    name, detail, flags = match.groups()
    name = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    interfaces = entry.setdefault("interfaces", {})
    path: Path
    if detail and re.fullmatch(_ADDRESS, detail):
        hops = interfaces.setdefault(name, Item()).setdefault("next_hops", {})
        if detail in hops:
            raise ValueError(f"Duplicate MFIB next hop: {line}")
        path = hops[detail] = Path()
    else:
        if name in interfaces:
            raise ValueError(f"Duplicate MFIB interface: {line}")
        path = interfaces[name] = Item()
        if detail and not unset(detail):
            path["detail"] = detail
    if not unset(flags.strip()):
        path["flags"] = flags.split()
    return path


def forwarding_counts(values: str, line: str) -> ForwardingCounts:
    """Handle slash-delimited counters containing N/A placeholders."""
    try:
        return parse_counts(
            re.sub("(?i)n/a|(?<!-)--(?!-)|unknown", "NA", values.strip())
        )
    except ValueError as error:
        raise ValueError(f"Invalid forwarding counters: {line}") from error


def read_forwarding(entry: Forwarding, line: str) -> None:
    """Decode one software or hardware counter line for MFIB and MFIB count."""
    field, _, values = line.partition(":")
    counts = forwarding_counts(values, line)
    if not counts:
        return
    if field == "SW Forwarding" and "software" not in entry:
        entry["software"] = counts
    elif field == "HW Forwarding" and "hardware" not in entry:
        entry["hardware"] = counts
    else:
        raise ValueError(f"Invalid or duplicate forwarding counters: {line}")


def _packets(item: Path | None, line: str) -> None:
    match = re.fullmatch(r"Pkts: (\S+)(?:\s+Rate: *(.*))?", line)
    if not match or item is None:
        raise ValueError(f"Invalid MFIB packet counters: {line}")
    parts = re.sub("(?i)n/a", "NA", match[1]).split("/")
    if len(parts) != 3 or any(not unset(n) and not n.isdecimal() for n in parts):
        raise ValueError(f"Invalid MFIB packet counters: {line}")
    if any(
        key in item for key in ("hw_packets", "fs_packets", "ps_packets", "rate_pps")
    ):
        raise ValueError(f"Duplicate MFIB packet counters: {line}")
    hw, fs, ps = parts
    if not unset(hw):
        item["hw_packets"] = int(hw)
    if not unset(fs):
        item["fs_packets"] = int(fs)
    if not unset(ps):
        item["ps_packets"] = int(ps)
    if not match[2] or unset(match[2].removesuffix(" pps")):
        return
    rate = re.fullmatch(r"(\d+(?:\.\d+)?)\s+pps", match[2])
    if not rate:
        raise ValueError(f"Invalid MFIB rate: {line}")
    item["rate_pps"] = float(rate[1]) if "." in rate[1] else int(rate[1])


def _counters(entry: Entry, item: Path | None, line: str) -> None:
    if line.startswith(("SW Forwarding:", "HW Forwarding:")):
        read_forwarding(entry, line)
    elif " OIF-IC count:" in line:
        read_fields(
            cast(dict[str, object], entry),
            line,
            (
                r"(?P<flag_mask>\S+)\s+OIF-IC count: (?P<oif_ic_count>\S+), "
                r"OIF-A count: (?P<oif_a_count>\S+)",
            ),
            {"oif_ic_count", "oif_a_count"},
        )
    elif line.startswith("Pkts:"):
        _packets(item, line)
    elif item is not None and (
        match := re.fullmatch(r"CEF: Adjacency with MAC: (\S+)", line)
    ):
        if "cef_adjacency_mac" in item:
            raise ValueError(f"Duplicate MFIB adjacency: {line}")
        if not unset(match[1]):
            item["cef_adjacency_mac"] = match[1]
    elif item is not None and (match := re.fullmatch(r"CEF: OCE \((.+)\)", line)):
        if "cef_oce" in item:
            raise ValueError(f"Duplicate MFIB OCE: {line}")
        if not unset(match[1]):
            item["cef_oce"] = match[1]
    else:
        raise ValueError(f"Invalid MFIB detail: {line}")


def _data_lines(output: str) -> list[str]:
    """Skip the optional command echo and flag legend preceding the table."""
    lines = content_lines(output)
    if lines and lines[0].startswith("Entry Flags:"):
        for index, line in enumerate(lines):
            if line.startswith("I/O Item Counts:"):
                return lines[index + 1 :]
            if " - " not in line and not line.startswith(
                ("Forwarding Counts:", "Other counts:")
            ):
                raise ValueError(f"Invalid MFIB legend: {line}")
        raise ValueError("Incomplete MFIB legend")
    return lines


@register(OS.CISCO_IOSXE, "show ipv6 mfib")
@register(OS.CISCO_IOSXE, "show ipv6 mfib verbose")
@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 mfib (?P<group>{_IPV6})(?: (?P<source>{_IPV6}))?",
    doc_template="show ipv6 mfib <group> [<source>]",
)
@register(
    OS.CISCO_IOSXE,
    r"show ipv6 mfib vrf (?P<vrf>[^\s|]+)"
    rf"(?: (?P<group>{_IPV6}) (?P<source>{_IPV6})(?: verbose)?)?",
    doc_template="show ipv6 mfib vrf <vrf> [<group> <source> [verbose]]",
)
class ShowIpv6MfibParser(BaseParser[ShowIpv6MfibResult, "ShowIpv6MfibResultWithNulls"]):
    """Parse IPv6 MFIB entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MfibResult:
        """Keep entries without a table heading separate from named VRFs."""
        result = ShowIpv6MfibResult()
        groups = entry = item = None
        for line in _data_lines(output):
            if re.fullmatch(r"VRF \S+", line) or line == "Default":
                name = line.removeprefix("VRF ")
                vrfs = result.setdefault("vrfs", {})
                if name in vrfs:
                    raise ValueError(f"Duplicate MFIB table: {line}")
                groups = vrfs[name] = {}
                entry = item = None
            elif line.startswith("("):
                if groups is None:
                    groups = result.setdefault("groups", {})
                entry = _entry(groups, line)
                item = None
            elif entry is None:
                raise ValueError(f"Expected MFIB entry: {line}")
            elif " Flags:" in line:
                item = _item(entry, line)
            else:
                _counters(entry, item, line)
        if not groups:
            raise ValueError("No MFIB entries found")
        return result
