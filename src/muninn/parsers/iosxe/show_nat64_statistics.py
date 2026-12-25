"""Parser for 'show nat64 statistics' on IOS-XE."""

import re
from collections.abc import Iterator
from ipaddress import IPv6Interface
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    IPV6_PREFIX,
    MISSING,
    NUMBER,
    insert,
    missing,
    numbers,
    table_lines,
)
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, Prefix, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_statistics import (
        ShowNat64StatisticsResultWithNulls,
    )


AccessList = Annotated[str, SchemaDoc("Access list name.")]
NatPoolName = Annotated[str, SchemaDoc("NAT pool name.")]
FirstAddress = Annotated[str, SchemaDoc("First IP address in the range.")]
TranslationType = Annotated[
    str, SchemaDoc("Translation type, such as Stateful or MAP-T.")
]


class PacketCounts(TypedDict):
    """Packet totals for stateful NAT64 or a global prefix."""

    packets_translated_ipv4_to_ipv6: NotRequired[int]
    packets_translated_ipv6_to_ipv4: NotRequired[int]


class PrefixStats(PacketCounts):
    """Counters for one NAT64 prefix."""

    packets_dropped: NotRequired[int]


class GlobalStats(TypedDict):
    """Global statistics grouped by prefix within each printed VRF."""

    prefixes: NotRequired[dict[Prefix, PrefixStats]]
    vrfs: NotRequired[dict[VrfName, dict[Prefix, PrefixStats]]]


class InterfaceStats(TypedDict):
    """Interface counters printed either as totals or by translation type."""

    ipv4_configured: NotRequired[bool | str]
    ipv6_configured: NotRequired[bool | str]
    stateful_prefix: NotRequired[str]
    packets_translated_ipv4_to_ipv6: NotRequired[int]
    packets_translated_ipv6_to_ipv4: NotRequired[int]
    ipv4_to_ipv6_by_type: NotRequired[dict[TranslationType, int]]
    ipv6_to_ipv4_by_type: NotRequired[dict[TranslationType, int]]
    packets_dropped: NotRequired[int]


class AddressRange(TypedDict):
    """Start and end addresses of a dynamic pool range."""

    start_address: str
    end_address: str


class DynamicMapping(TypedDict):
    """Reference count and allocation statistics for an ACL and pool."""

    refcount: NotRequired[int]
    address_ranges: NotRequired[dict[FirstAddress, AddressRange]]
    total_addresses: NotRequired[int]
    allocated_addresses: NotRequired[int]
    allocated_percent: NotRequired[int]
    address_exhaustion_packet_count: NotRequired[int]


class PacketStats(TypedDict):
    """Packet counters printed separately from the translation summary."""

    cef_translated_packets: NotRequired[int]
    cef_punted_packets: NotRequired[int]
    dropped: NotRequired[int]
    hits: NotRequired[int]
    misses: NotRequired[int]


class ShowNat64StatisticsResult(TypedDict):
    """Full NAT64 statistics or the sections selected by a filter."""

    nat64_enabled_interfaces: NotRequired[int]
    stateful_nat64: NotRequired[PacketCounts]
    global_statistics: NotRequired[GlobalStats]
    prefix_statistics: NotRequired[dict[Prefix, PrefixStats]]
    interfaces: NotRequired[dict[InterfaceName, InterfaceStats]]
    total_active_translations: NotRequired[int]
    static_translations: NotRequired[int]
    dynamic_translations: NotRequired[int]
    extended_translations: NotRequired[int]
    active_sessions: NotRequired[int]
    expired_entries: NotRequired[int]
    hits: NotRequired[int]
    misses: NotRequired[int]
    dynamic_mappings: NotRequired[dict[AccessList, dict[NatPoolName, DynamicMapping]]]
    packets: NotRequired[PacketStats]


_HEADERS = {
    "Number of packets translated by stateful NAT64:": "stateful_nat64",
    "Global Statistics": "global_statistics",
    "NAT64 Prefix Statistics": "prefix_statistics",
    "NAT64 Interface Statistics": "interfaces",
    "Interface Statistics": "interfaces",
    "Dynamic Mapping Statistics": "dynamic_mappings",
    "Number of packets:": "packets",
}
_HITS = re.compile(rf"Hits:\s*(?P<hits>{NUMBER})\s+Misses:\s*(?P<misses>{NUMBER})")
_SUMMARY = (
    re.compile(
        rf"Number of NAT64 enabled interfaces:\s*(?P<nat64_enabled_interfaces>{NUMBER})"
    ),
    re.compile(
        rf"Total active translations:\s*(?P<total_active_translations>{NUMBER})\s*"
        rf"\((?P<static_translations>{NUMBER}) static,\s*"
        rf"(?P<dynamic_translations>{NUMBER}) dynamic,\s*"
        rf"(?P<extended_translations>{NUMBER}) extended\)"
    ),
    re.compile(rf"Active sessions:\s*(?P<active_sessions>{NUMBER})"),
    re.compile(rf"Number of expired entries:\s*(?P<expired_entries>{NUMBER})"),
    _HITS,
)
_PACKETS = (
    re.compile(
        rf"CEF Translated:\s*(?P<cef_translated_packets>{NUMBER})\s+"
        rf"CEF Punted packets:\s*(?P<cef_punted_packets>{NUMBER})"
    ),
    re.compile(rf"Dropped:\s*(?P<dropped>{NUMBER})"),
    _HITS,
)
_TRANSLATED = (
    re.compile(
        r"Packets translated \(IPv4 -> IPv6\):\s*"
        rf"(?P<packets_translated_ipv4_to_ipv6>{NUMBER})"
    ),
    re.compile(
        r"Packets translated \(IPv6 -> IPv4\):\s*"
        rf"(?P<packets_translated_ipv6_to_ipv4>{NUMBER})"
    ),
)
_DROPPED = re.compile(rf"Packets dropped:\s*(?P<packets_dropped>{NUMBER})")
_PREFIX = re.compile(rf"Prefix:\s*({IPV6_PREFIX})(?:\s+-\s+vrf\s+(\S+))?")
_INTERFACE = re.compile(rf"({INTERFACE_NAME})\s*\(IPv4 ([^,]+),\s*IPv6 ([^)]+)\):")
_STATEFUL = re.compile(rf"Stateful Prefix:\s*({IPV6_PREFIX}|{MISSING})")
_DIRECTIONS = {
    "Packets translated (IPv4 -> IPv6)": "ipv4_to_ipv6_by_type",
    "Packets translated (IPv6 -> IPv4)": "ipv6_to_ipv4_by_type",
}
_TYPE_COUNT = re.compile(rf"(\S+):\s*({NUMBER})")
_MAPPING = re.compile(rf"access-list\s+(\S+)\s+pool\s+(\S+)\s+refcount\s+({NUMBER})")
_POOL = re.compile(r"pool\s+(\S+):")
_RANGE = re.compile(rf"start\s+({IPV4_ADDRESS})\s+end\s+({IPV4_ADDRESS})")
_ALLOCATION = (
    re.compile(
        rf"total addresses\s+(?P<total_addresses>{NUMBER}),\s*"
        rf"allocated\s+(?P<allocated_addresses>{NUMBER})\s+\((?P<allocated_percent>{NUMBER})%?\)"
    ),
    re.compile(
        r"address exhaustion packet count\s+"
        rf"(?P<address_exhaustion_packet_count>{NUMBER})"
    ),
)


def _counters(target: dict, line: str, patterns: tuple[re.Pattern[str], ...]) -> None:
    for pattern in patterns:
        if match := pattern.fullmatch(line):
            for key, value in numbers(**match.groupdict()).items():
                insert(target, key, value, line)
            return
    raise ValueError(f"Unexpected NAT64 counter: {line}")


def _blocks(
    lines: list[str], header: re.Pattern[str]
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Group each prefix, interface, or ACL with its own detail lines."""
    current = None
    details: list[str] = []
    for line in lines:
        if match := header.fullmatch(line):
            if current:
                yield current, details
            current = match
            details = []
        elif current:
            details.append(line)
        else:
            raise ValueError(f"Unexpected NAT64 statistics row: {line}")
    if current:
        yield current, details


def _counter_block(
    header: str, lines: list[str], patterns: tuple[re.Pattern[str], ...]
) -> dict:
    counters: dict = {}
    for line in lines:
        _counters(counters, line, patterns)
    if len(lines) != len(patterns):
        raise ValueError(f"Incomplete NAT64 counters for {header}")
    return counters


def _global_statistics(lines: list[str]) -> dict:
    result: dict = {}
    for match, details in _blocks(lines, _PREFIX):
        prefix, vrf = match.groups()
        if vrf:
            prefixes = result.setdefault("vrfs", {}).setdefault(vrf, {})
        else:
            prefixes = result.setdefault("prefixes", {})
        counts = _counter_block(match[0], details, (*_TRANSLATED, _DROPPED))
        insert(prefixes, prefix, counts, match[0])
    return result


def _prefix_statistics(lines: list[str]) -> dict:
    prefixes: dict = {}
    for match, details in _blocks(lines, _STATEFUL):
        try:
            IPv6Interface(match[1])
        except ValueError as exc:
            raise ValueError(f"Invalid stateful prefix: {match[0]}") from exc
        if not details:
            raise ValueError(f"Missing counters for {match[0]}")
        counts: dict = {}
        insert(prefixes, match[1], counts, match[0])
        seen: set[str] = set()
        for line in details:
            label = line.partition(":")[0]
            if label in seen:
                raise ValueError(f"Duplicate NAT64 counter: {line}")
            seen.add(label)
            _counters(counts, line, (*_TRANSLATED, _DROPPED))
    return prefixes


def _interfaces(lines: list[str]) -> dict:
    interfaces: dict = {}
    for header, details in _blocks(lines, _INTERFACE):
        name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        entry: dict = {}
        for key, state in zip(
            ("ipv4_configured", "ipv6_configured"), header.groups()[1:], strict=True
        ):
            if not missing(state):
                entry[key] = {"configured": True, "not configured": False}.get(
                    state, state
                )
        by_type: dict | None = None
        for line in details:
            if match := _STATEFUL.fullmatch(line):
                if not missing(match[1]):
                    insert(entry, "stateful_prefix", match[1], line)
            elif line in _DIRECTIONS:
                by_type = {}
                insert(entry, _DIRECTIONS[line], by_type, line)
            elif by_type is not None and (match := _TYPE_COUNT.fullmatch(line)):
                if not missing(match[2]):
                    insert(by_type, match[1], int(match[2]), line)
            else:
                _counters(entry, line, (*_TRANSLATED, _DROPPED))
        insert(interfaces, name, entry, header[0])
    return interfaces


def _mappings(lines: list[str]) -> dict:
    mappings: dict = {}
    for header, details in _blocks(lines, _MAPPING):
        acl, pool, refcount = header.groups()
        entry: dict = numbers(refcount=refcount)
        insert(mappings.setdefault(acl, {}), pool, entry, header[0])
        for line in details:
            if match := _POOL.fullmatch(line):
                if match[1] != pool:
                    raise ValueError(f"Unexpected NAT64 pool: {line}")
                pool = None
            elif match := _RANGE.fullmatch(line):
                addresses = AddressRange(start_address=match[1], end_address=match[2])
                insert(
                    entry.setdefault("address_ranges", {}), match[1], addresses, line
                )
            else:
                _counters(entry, line, _ALLOCATION)
    return mappings


def _sections(output: str) -> Iterator[tuple[str, list[str]]]:
    """Resume summary counters even if the initial translation total is absent."""
    section = "summary"
    lines: list[str] = []
    for line in table_lines(
        output,
        "NAT64 Statistics",
        wrap_before=r"\(IPv4 |refcount |pool \S+ refcount |-\s+vrf\s",
    ):
        if line in _HEADERS or (
            section not in {"packets", "summary"}
            and any(pattern.fullmatch(line) for pattern in _SUMMARY)
        ):
            yield section, lines
            section = _HEADERS.get(line, "summary")
            lines = []
        if line not in _HEADERS:
            lines.append(line)
    yield section, lines


_READERS = {
    "global_statistics": _global_statistics,
    "prefix_statistics": _prefix_statistics,
    "interfaces": _interfaces,
    "dynamic_mappings": _mappings,
}


@register(
    OS.CISCO_IOSXE,
    rf"show nat64 statistics prefix stateful (?P<prefix>{IPV6_PREFIX})",
    doc_template="show nat64 statistics prefix stateful <prefix>",
)
@register(OS.CISCO_IOSXE, "show nat64 statistics global")
@register(OS.CISCO_IOSXE, "show nat64 statistics mapping dynamic")
@register(
    OS.CISCO_IOSXE,
    r"show nat64 statistics mapping dynamic acl (?P<acl>[^\s|]+)",
    doc_template="show nat64 statistics mapping dynamic acl <acl>",
)
@register(
    OS.CISCO_IOSXE,
    r"show nat64 statistics mapping dynamic pool (?P<pool>[^\s|]+)",
    doc_template="show nat64 statistics mapping dynamic pool <pool>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show nat64 statistics interface (?!.*\|)(?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show nat64 statistics interface <interface>",
)
@register(OS.CISCO_IOSXE, "show nat64 statistics")
class ShowNat64StatisticsParser(
    BaseParser[ShowNat64StatisticsResult, "ShowNat64StatisticsResultWithNulls"]
):
    """Parse 'show nat64 statistics' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat64StatisticsResult:
        """Read the selected sections, keeping packet and translation hits separate."""
        result: dict = {}
        for section, lines in _sections(output):
            if section == "summary":
                for line in lines:
                    _counters(result, line, _SUMMARY)
            elif section in _READERS:
                insert(result, section, _READERS[section](lines), section)
            else:
                patterns = _TRANSLATED if section == "stateful_nat64" else _PACKETS
                insert(
                    result, section, _counter_block(section, lines, patterns), section
                )
        if all(value == {} for value in result.values()):
            raise ValueError("No NAT64 statistics found")
        return cast(ShowNat64StatisticsResult, result)
