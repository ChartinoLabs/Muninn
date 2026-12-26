"""Parse IOS-XE show ip mfib summary."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, mfib_tables, read_fields
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mfib_summary import ShowIpMfibSummaryResultWithNulls


class Counts(TypedDict, total=False):
    """Total, forwarding, non-forwarding, and deleted items."""

    total: int
    forwarding: int
    non_forwarding: int
    deleted: int


class Summary(TypedDict, total=False):
    """MFIB table size, forwarding prefix counts, and database identifiers."""

    prefixes: Counts
    ioitems: Counts
    source_group: int
    star_group: int
    star_group_mask: int
    table_id: str
    instance: str
    database_epoch: int


class ShowIpMfibSummaryResult(TypedDict):
    """IPv4 or IPv6 MFIB summary by VRF."""

    vrfs: dict[VrfName, Summary]


_FIELDS = (
    r"Forwarding prefixes: \[(?P<source_group>\S+) \(S,G\), "
    r"(?P<star_group>\S+) \(\*,G\), (?P<star_group_mask>\S+) \(\*,G/m\)\]",
    r"Table id (?P<table_id>\S+), instance (?P<instance>\S+)",
    r"Database: epoch (?P<database_epoch>\S+)",
)
_NUMERIC = {"source_group", "star_group", "star_group_mask", "database_epoch"}


def _summary(lines: list[str]) -> Summary:
    fields: dict[str, object] = {}
    for line in lines:
        if match := re.match(r"\S+ (prefixes|ioitems) ", line):
            if match[1] in fields:
                raise ValueError(f"Duplicate MFIB counts: {line}")
            counts: dict[str, object] = {}
            read_fields(
                counts,
                line,
                (
                    r"(?P<total>\S+) \S+ \((?P<forwarding>(?i:n/a)|[^/ ]+)/"
                    r"(?P<non_forwarding>(?i:n/a)|[^/ ]+)/"
                    r"(?P<deleted>(?i:n/a)|[^/ ]+) fwd/non-fwd/deleted\)",
                ),
                {"total", "forwarding", "non_forwarding", "deleted"},
            )
            fields[match[1]] = counts
        else:
            read_fields(fields, line, _FIELDS, _NUMERIC)
    if not fields:
        raise ValueError("Missing MFIB summary")
    return cast(Summary, fields)


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 mfib vrf (?P<vrf>[^\s|]+) summary",
    doc_template="show ipv6 mfib vrf <vrf> summary",
)
@register(
    OS.CISCO_IOSXE,
    r"show ip mfib vrf (?P<vrf>[^\s|]+) summary",
    doc_template="show ip mfib vrf <vrf> summary",
)
@register(OS.CISCO_IOSXE, "show ipv6 mfib summary")
@register(OS.CISCO_IOSXE, "show ip mfib summary")
class ShowIpMfibSummaryParser(
    BaseParser[ShowIpMfibSummaryResult, "ShowIpMfibSummaryResultWithNulls"]
):
    """Parse show ip mfib summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMfibSummaryResult:
        """Keep printed counts and hexadecimal identifiers for either family."""
        return {
            "vrfs": {
                name: _summary(rows)
                for name, rows in mfib_tables(content_lines(output))
            }
        }
