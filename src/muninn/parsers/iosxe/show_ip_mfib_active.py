"""Parse IOS-XE show ip mfib active."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._multicast import (
    CELL,
    content_lines,
    counter,
    mfib_tables,
    read_fields,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mfib_active import ShowIpMfibActiveResultWithNulls


class Rate(TypedDict, total=False):
    """Packet and bit rates with their measurement intervals."""

    pps: int
    kbps: int
    interval_seconds: int
    last_kbps: int
    last_seconds: int


class Rates(TypedDict, total=False):
    """Software and hardware rates of an active tree."""

    software: Rate
    hardware: Rate


class Group(TypedDict, total=False):
    """Active source trees and shared tree for one group."""

    sources: dict[SourceAddress, Rates]
    rp_tree: Rates


class ShowIpMfibActiveResult(TypedDict):
    """Sending threshold and active multicast groups by VRF."""

    threshold_kbps: NotRequired[int]
    vrfs: dict[VrfName, dict[GroupAddress, Group]]


_RATE = (
    rf"(?P<pps>{CELL}) pps/(?P<kbps>{CELL}) kbps\((?P<interval_seconds>{CELL})sec\)"
    rf"(?:, (?P<last_kbps>{CELL}) kbps\(last (?P<last_seconds>{CELL}) sec\))?"
)
_COUNTERS = {"pps", "kbps", "interval_seconds", "last_kbps", "last_seconds"}


def _rates(lines: list[str]) -> Rates:
    rates: dict[str, Rate] = {}
    for line in lines:
        label, sep, _ = line.partition(" Rate: ")
        key = {"SW": "software", "HW": "hardware"}.get(label)
        if not key or not sep:
            raise ValueError(f"Invalid MFIB rate: {line}")
        fields: dict[str, object] = {}
        read_fields(fields, line, (rf"{label} Rate: {_RATE}",), _COUNTERS)
        add(rates, key, cast(Rate, fields), line)
    return cast(Rates, rates)


def _group(entry: Group, rows: list[str]) -> None:
    for header, lines in blocks(rows, rf"(?:Source: ({IPV4_ADDRESS})|RP-tree),"):
        if not lines:
            raise ValueError(f"Missing MFIB rates: {header[0]}")
        rates = _rates(lines)
        if header[1]:
            add(entry.setdefault("sources", {}), header[1], rates, header[0])
        elif "rp_tree" in entry:
            raise ValueError(f"Duplicate RP tree: {header[0]}")
        else:
            entry["rp_tree"] = rates


def _groups(rows: list[str]) -> dict[str, Group]:
    groups: dict[str, Group] = {}
    for header, body in blocks(rows, rf"Group: ({IPV4_ADDRESS})"):
        if not body:
            raise ValueError(f"Missing active trees: {header[0]}")
        _group(groups.setdefault(header[1], Group()), body)
    if not groups:
        raise ValueError("No active MFIB groups")
    return groups


@register(
    OS.CISCO_IOSXE,
    r"show ip mfib vrf (?P<vrf>[^\s|]+) active",
    doc_template="show ip mfib vrf <vrf> active",
)
@register(OS.CISCO_IOSXE, "show ip mfib active")
class ShowIpMfibActiveParser(
    BaseParser[ShowIpMfibActiveResult, "ShowIpMfibActiveResultWithNulls"]
):
    """Parse show ip mfib active."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMfibActiveResult:
        """Retain the threshold, table names, and reported rate intervals."""
        lines = content_lines(output)
        header = lines.pop(0) if lines else ""
        match = re.fullmatch(r"Active Multicast Sources - sending >= (.+) kbps", header)
        if not match:
            raise ValueError(f"Invalid MFIB threshold: {header}")
        result = ShowIpMfibActiveResult(
            vrfs={name: _groups(rows) for name, rows in mfib_tables(lines)}
        )
        if (value := counter(match[1], header)) is not None:
            result["threshold_kbps"] = value
        return result
