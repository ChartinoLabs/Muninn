"""Parse IOS-XE show ip igmp membership."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import aligned_row, content_lines, unset
from muninn.parsers.iosxe.show_ip_mfib import SourceAddress
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_membership import (
        ShowIpIgmpMembershipResultWithNulls,
    )


class Membership(TypedDict, total=False):
    """Reporter, timers, and flags on one interface."""

    reporter: str
    uptime: str
    expires: str
    flags: str


class ShowIpIgmpMembershipResult(TypedDict):
    """IGMP membership by group, source, and interface."""

    groups: dict[GroupAddress, dict[SourceAddress, dict[InterfaceName, Membership]]]


_ROW = re.compile(
    rf"(\*|{IPV4_ADDRESS}),({IPV4_ADDRESS}) +(\S+) +(\S+) +(\S+)"
    rf" +(\S+) +({INTERFACE_NAME})"
)


def _membership(reporter: str, uptime: str, expires: str, flags: str) -> Membership:
    entry = Membership()
    if not unset(reporter):
        entry["reporter"] = reporter
    if not unset(uptime):
        entry["uptime"] = uptime
    if not unset(expires):
        entry["expires"] = expires
    if not unset(flags):
        entry["flags"] = flags
    return entry


def _rows(output: str) -> Iterator[re.Match[str]]:
    lines = content_lines(output, aligned=True)
    labels = ["Channel/Group", "Reporter", "Uptime", "Exp.", "Flags", "Interface"]
    rows = iter(lines)
    for header in rows:
        if header.split() == labels:
            break
        if not (
            header.startswith(("Flags:", "Channel/Group-Flags:", "Reporter:"))
            or " - " in header
        ):
            raise ValueError(f"Invalid IGMP membership legend: {header}")
    else:
        raise ValueError("Missing IGMP membership heading")
    offsets = [0, *(header.index(label) for label in labels[1:])]
    for raw in rows:
        match = _ROW.fullmatch(raw.strip())
        if not match and len(raw) <= offsets[-1]:
            interface = next(rows, "").strip()
            if not re.fullmatch(INTERFACE_NAME, interface):
                raise ValueError(f"Invalid IGMP membership: {raw}")
            raw = raw.ljust(offsets[-1]) + interface
        match = match or _ROW.fullmatch(aligned_row(raw, offsets))
        if not match:
            raise ValueError(f"Invalid IGMP membership: {raw}")
        yield match


@register(OS.CISCO_IOSXE, "show ip igmp membership")
class ShowIpIgmpMembershipParser(
    BaseParser[ShowIpIgmpMembershipResult, "ShowIpIgmpMembershipResultWithNulls"]
):
    """Parse show ip igmp membership."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpMembershipResult:
        """Read the membership table following the flag and reporter legends."""
        groups: dict[str, dict[str, dict[str, Membership]]] = {}
        for match in _rows(output):
            source, group, reporter, uptime, expires, flags, interface = match.groups()
            name = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
            interfaces = groups.setdefault(group, {}).setdefault(source, {})
            if name in interfaces:
                raise ValueError(f"Duplicate IGMP membership: {match[0]}")
            interfaces[name] = _membership(reporter, uptime, expires, flags)
        if not groups:
            raise ValueError("No IGMP memberships found")
        return {"groups": groups}
