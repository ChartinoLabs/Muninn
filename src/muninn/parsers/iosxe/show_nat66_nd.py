"""Parse 'show nat66 nd' on IOS-XE."""

import re
from ipaddress import IPv6Interface
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._nat64 import IPV6_ADDRESS, IPV6_PREFIX, match_row
from muninn.parsers.iosxe._routing import blocks
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat66_nd import ShowNat66NdResultWithNulls


class ShowNat66NdResult(TypedDict):
    """NAT66 neighbor discovery prefixes and individual IPv6 addresses."""

    nd_prefix_db: NotRequired[list[str]]
    ipv6_nd_entries: NotRequired[list[str]]


_SECTION = re.compile(r"ND prefix DB:|ipv6 ND entries:")
_PREFIX = re.compile(IPV6_PREFIX)
_ADDRESS = re.compile(IPV6_ADDRESS)


def _values(header: str, rows: list[str], pattern: re.Pattern[str]) -> list[str]:
    if not rows:
        raise ValueError(f"No entries under {header}")
    seen: set[str] = set()
    for line in rows:
        match_row(pattern, line)
        try:
            IPv6Interface(line)
        except ValueError as exc:
            raise ValueError(f"Invalid NAT66 entry: {line}") from exc
        if line in seen:
            raise ValueError(f"Duplicate NAT66 entry: {line}")
        seen.add(line)
    return rows


@register(OS.CISCO_IOSXE, "show nat66 nd")
class ShowNat66NdParser(BaseParser[ShowNat66NdResult, "ShowNat66NdResultWithNulls"]):
    """Parse the NAT66 neighbor discovery report."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat66NdResult:
        """Keep the prefix database separate from the ND entries."""
        body = command_body(output, r"(?:do )?show nat66 nd")
        lines = [line.strip() for line in body.splitlines() if line.strip()]
        if not lines or lines[0] != "NAT66 Neighbor Discovery":
            raise ValueError(f"Expected NAT66 Neighbor Discovery, got {lines[:1]}")
        result = ShowNat66NdResult()
        for header, rows in blocks(lines[1:], _SECTION):
            if header[0] == "ND prefix DB:" and "nd_prefix_db" not in result:
                result["nd_prefix_db"] = _values(header[0], rows, _PREFIX)
            elif header[0] == "ipv6 ND entries:" and "ipv6_nd_entries" not in result:
                result["ipv6_nd_entries"] = _values(header[0], rows, _ADDRESS)
            else:
                raise ValueError(f"Duplicate NAT66 section: {header[0]}")
        return result
