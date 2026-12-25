"""Parse IOS-XE active IPv6 multicast sources."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import (
    ADDRESS,
    absent,
    fields,
    interface,
    rows,
)
from muninn.parsers.iosxe._multicast import CELL, counter, mfib_tables
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mfib_active import (
        ShowIpv6MfibActiveResultWithNulls,
    )


class Source(TypedDict, total=False):
    """Sending rate and optional source interface."""

    rate_kbps: int
    interface: str


class ShowIpv6MfibActiveResult(TypedDict):
    """Active sources by forwarding table, group, and address."""

    minimum_rate_kbps: NotRequired[int]
    vrfs: dict[VrfName, dict[GroupAddress, dict[SourceAddress, Source]]]


_ROW = re.compile(rf"\(({ADDRESS}), ({ADDRESS})\) ({CELL}) kbps(?: ({CELL}))?")


def _groups(lines: list[str]) -> dict[str, dict[str, Source]]:
    groups: dict[str, dict[str, Source]] = {}
    for line in lines:
        match = _ROW.fullmatch(line)
        if not match:
            raise ValueError(f"Invalid active multicast source: {line}")
        source, group, rate, port = match.groups()
        sources = groups.setdefault(group, {})
        if source in sources:
            raise ValueError(f"Duplicate active multicast source: {line}")
        entry = sources[source] = Source()
        if (value := counter(rate, line)) is not None:
            entry["rate_kbps"] = value
        if port and not absent(port):
            entry["interface"] = interface(port, line)
    if not groups:
        raise ValueError("Missing active multicast sources")
    return groups


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 mfib (?P<group>{ADDRESS}) active",
    doc_template="show ipv6 mfib <group> active",
)
@register(OS.CISCO_IOSXE, "show ipv6 mfib active")
class ShowIpv6MfibActiveParser(
    BaseParser[ShowIpv6MfibActiveResult, "ShowIpv6MfibActiveResultWithNulls"]
):
    """Parse show ipv6 mfib active."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MfibActiveResult:
        """Read the rate threshold once for the tables that follow."""
        lines = rows(output)
        match = re.fullmatch(
            "Active Multicast Sources - sending >= "
            rf"(?P<minimum_rate_kbps>{CELL}) kbps",
            lines[0],
        )
        if not match:
            raise ValueError(f"Invalid active multicast heading: {lines[0]}")
        result = cast(ShowIpv6MfibActiveResult, fields(match, "minimum_rate_kbps"))
        result["vrfs"] = {name: _groups(body) for name, body in mfib_tables(lines[1:])}
        return result
