"""Parse 'show ip nat limits all-host' on IOS-XE."""

import re
from ipaddress import IPv4Address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._isis import aligned_row
from muninn.parsers.iosxe._nat64 import NUMBER, insert, match_row, numbers
from muninn.parsers.iosxe._routing import lines
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nat_limits_all_host import (
        ShowIpNatLimitsAllHostResultWithNulls,
    )


HostAddress = Annotated[str, SchemaDoc("IPv4 address of the host with a NAT limit.")]


class HostLimit(TypedDict):
    """Translation limit and counters for a host."""

    max_entries: NotRequired[int]
    use_count: NotRequired[int]
    miss_count: NotRequired[int]


class ShowIpNatLimitsAllHostResult(TypedDict):
    """NAT limits by host and the reported number of limit entries."""

    hosts: dict[HostAddress, HostLimit]
    total_limit_entries: NotRequired[int]


_ROW = re.compile(rf"({IPV4_ADDRESS})\s+({NUMBER})\s+({NUMBER})\s+({NUMBER})")
_TOTAL = re.compile(rf"Total number of limit entries:\s*({NUMBER})")


@register(OS.CISCO_IOSXE, "show ip nat limits all-host")
class ShowIpNatLimitsAllHostParser(
    BaseParser[ShowIpNatLimitsAllHostResult, "ShowIpNatLimitsAllHostResultWithNulls"]
):
    """Parse the NAT host limit table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowIpNatLimitsAllHostResult:
        """Read each host row and the separate total."""
        rows = lines(output, aligned=True)
        if (
            not rows
            or " ".join(rows[0].split()) != "Host Max Entries Use Count Miss Count"
        ):
            raise ValueError(f"Expected NAT limit heading, got {rows[:1]}")
        header = rows.pop(0)
        starts = [0, *(header.index(label) for label in ("Max", "Use", "Miss"))]
        total = None
        hosts: dict[str, HostLimit] = {}
        for line in rows:
            if total is not None:
                raise ValueError(f"Unexpected row after NAT limit total: {line}")
            if footer := _TOTAL.fullmatch(line.strip()):
                total = footer[1]
                continue
            if SEPARATOR_DASH_RE.fullmatch(line.strip()):
                continue
            row = _ROW.fullmatch(line.strip()) or match_row(
                _ROW, aligned_row(line, _ROW, starts)
            )
            host, maximum, used, missed = row.groups()
            try:
                IPv4Address(host)
            except ValueError as exc:
                raise ValueError(f"Invalid NAT host: {line}") from exc
            entry = HostLimit(
                **numbers(max_entries=maximum, use_count=used, miss_count=missed)
            )
            insert(hosts, host, entry, line)
        if not hosts and total != "0":
            raise ValueError("No NAT limit entries found")
        return ShowIpNatLimitsAllHostResult(
            hosts=hosts, **numbers(total_limit_entries=total)
        )
