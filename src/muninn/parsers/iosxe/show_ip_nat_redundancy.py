"""Parse 'show ip nat redundancy' on IOS-XE."""

import re
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    MISSING,
    NUMBER,
    insert,
    match_row,
    missing,
    numbers,
)
from muninn.parsers.iosxe._routing import table_rows
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nat_redundancy import (
        ShowIpNatRedundancyResultWithNulls,
    )


NatAddress = Annotated[str, SchemaDoc("IPv4 address in the NAT redundancy table.")]


class RedundancyEntry(TypedDict):
    """Redundancy settings and use count for one address."""

    redundancy_name: NotRequired[str]
    id: NotRequired[int]
    use_count: NotRequired[int]


class ShowIpNatRedundancyResult(TypedDict):
    """NAT redundancy entries by IP address."""

    ip_address: dict[NatAddress, RedundancyEntry]


_ROW = re.compile(rf"({IPV4_ADDRESS})(?:\s+({MISSING}|\S+))?\s+({NUMBER})\s+({NUMBER})")
_ONE_COUNTER = re.compile(rf"({IPV4_ADDRESS})\s+({MISSING}|\S+)\s+({NUMBER})")
_WRAP = re.compile(
    rf"(?m)^([ \t]*{IPV4_ADDRESS}[ \t]+\S+)\r?\n[ \t]+(?={NUMBER}[ \t]+{NUMBER}\s*$)"
)


def _entry(line: str) -> tuple[str, RedundancyEntry]:
    # Each counter is right-aligned in ten spaces relative to the end of the
    # variable-width name. A blank name leaves a gap after the address.
    if (row := _ROW.fullmatch(line)) and (row[2] or row.start(3) > row.end(1) + 1):
        ip, name, identifier, count = row.groups()
    else:
        row = match_row(_ONE_COUNTER, line)
        ip, name, value = row.groups()
        blank_id = row.start(3) - row.end(2) >= 10
        identifier, count = (None, value) if blank_id else (value, None)
    try:
        IPv4Address(ip)
    except ValueError as exc:
        raise ValueError(f"Invalid NAT address: {line}") from exc
    entry = RedundancyEntry(**numbers(id=identifier, use_count=count))
    if not missing(name):
        entry["redundancy_name"] = name
    return ip, entry


@register(OS.CISCO_IOSXE, "show ip nat redundancy")
class ShowIpNatRedundancyParser(
    BaseParser[ShowIpNatRedundancyResult, "ShowIpNatRedundancyResultWithNulls"]
):
    """Parse the NAT redundancy table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.NAT, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpNatRedundancyResult:
        """Keep the ID and use count even for addresses without a redundancy name."""
        entries: dict[str, RedundancyEntry] = {}
        for line in table_rows(
            _WRAP.sub(r"\1 ", output), "IP Redundancy-Name ID Use-count"
        ):
            ip, entry = _entry(line)
            insert(entries, ip, entry, line)
        return ShowIpNatRedundancyResult(ip_address=entries)
