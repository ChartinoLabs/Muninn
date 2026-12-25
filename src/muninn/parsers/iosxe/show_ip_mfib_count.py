"""Parse IOS-XE show ip mfib count."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, mfib_tables, read_fields
from muninn.parsers.iosxe.show_ip_mfib import GroupRange
from muninn.parsers.iosxe.show_ipv6_mfib import Forwarding, read_forwarding
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mfib_count import ShowIpMfibCountResultWithNulls


class Group(TypedDict, total=False):
    """RP-tree, source counters, and printed totals for one group."""

    rp_tree: Forwarding
    sources: dict[SourceAddress, Forwarding]
    source_count: int
    packet_count: int


class Table(TypedDict):
    """Route counts and their group breakdown."""

    routes: NotRequired[int]
    star_group: NotRequired[int]
    star_group_mask: NotRequired[int]
    groups: dict[GroupRange, Group]


class ShowIpMfibCountResult(TypedDict):
    """Forwarding counts by VRF."""

    vrfs: dict[VrfName, Table]


def _table(line: str) -> Table:
    fields: dict[str, object] = {"groups": {}}
    read_fields(
        fields,
        line,
        (
            r"(?P<routes>\S+) routes, (?P<star_group>\S+) \(\*,G\)s, "
            r"(?P<star_group_mask>\S+) \(\*,G/m\)s",
        ),
        {"routes", "star_group", "star_group_mask"},
    )
    return cast(Table, fields)


def _section(group: Group, line: str) -> Forwarding | None:
    if line == "RP-tree," and "rp_tree" not in group:
        group["rp_tree"] = Forwarding()
        return group["rp_tree"]
    if match := re.fullmatch(rf"Source: ({IPV4_ADDRESS}),", line):
        sources = group.setdefault("sources", {})
        if match[1] in sources:
            raise ValueError(f"Duplicate MFIB source: {line}")
        sources[match[1]] = Forwarding()
        return sources[match[1]]
    if line.startswith("Totals - "):
        if "source_count" in group or "packet_count" in group:
            raise ValueError(f"Duplicate MFIB totals: {line}")
        read_fields(
            cast(dict[str, object], group),
            line,
            (
                r"Totals - Source count: (?P<source_count>\S+),"
                r" Packet count: (?P<packet_count>\S+)",
            ),
            {"source_count", "packet_count"},
        )
        return None
    raise ValueError(f"Invalid MFIB count section: {line}")


def _groups(table: Table, lines: list[str]) -> None:
    group = counters = None
    for line in lines:
        if match := re.fullmatch(rf"Group: ({IPV4_ADDRESS}(?:/\d+)?)", line):
            if match[1] in table["groups"]:
                raise ValueError(f"Duplicate MFIB group: {line}")
            group = table["groups"][match[1]] = Group()
            counters = None
        elif group is None:
            raise ValueError(f"Expected MFIB group: {line}")
        elif counters is not None and line.startswith(
            ("SW Forwarding:", "HW Forwarding:")
        ):
            read_forwarding(counters, line)
        else:
            counters = _section(group, line)


@register(OS.CISCO_IOSXE, "show ip mfib count")
class ShowIpMfibCountParser(
    BaseParser[ShowIpMfibCountResult, "ShowIpMfibCountResultWithNulls"]
):
    """Parse show ip mfib count."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMfibCountResult:
        """Read the table following the counter legends."""
        lines = content_lines(output)
        if lines and lines[0].startswith("Forwarding Counts:"):
            lines.pop(0)
        if lines and lines[0].startswith("Other counts:"):
            lines.pop(0)
        vrfs: dict[str, Table] = {}
        for name, rows in mfib_tables(lines):
            if not rows:
                raise ValueError(f"Missing MFIB counts for {name}")
            table = _table(rows[0])
            _groups(table, rows[1:])
            if table.get("routes") != 0 and not table["groups"]:
                raise ValueError("Missing MFIB group counters")
            vrfs[name] = table
        return {"vrfs": vrfs}
