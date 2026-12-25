"""Parse IOS-XE show ipv6 nhrp summary output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, counts, report_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_nhrp_summary import (
        ShowIpv6NhrpSummaryResultWithNulls,
    )


class CacheCounts(TypedDict, total=False):
    """NHRP cache counts by mapping type."""

    static: int
    dynamic: int
    incomplete: int


class Local(CacheCounts, total=False):
    """Local cache and LFIB counts."""

    entries: int
    lfib: int


class Remote(Local, total=False):
    """Remote cache and routing counts."""

    nhop: int
    bfd: int
    default: int
    temporary: int
    route: int
    rib: int
    h: int
    nho: int
    bgp: int


class ShowIpv6NhrpSummaryResult(CacheCounts, total=False):
    """IPv6 NHRP cache usage with remote and local breakdowns."""

    entries: int
    bytes: int
    remote: Remote
    local: Local


_MAPPINGS = (
    rf"(?P<static>{NUMBER}) static\s+(?P<dynamic>{NUMBER}) dynamic\s+"
    rf"(?P<incomplete>{NUMBER}) incomplete"
)
_LFIB = rf"(?P<lfib>{NUMBER}) lfib"
_REMOTE = (
    _MAPPINGS,
    rf"(?P<nhop>{NUMBER}) nhop\s+(?P<bfd>{NUMBER}) bfd",
    rf"(?P<default>{NUMBER}) default\s+(?P<temporary>{NUMBER}) temporary",
    rf"(?P<route>{NUMBER}) route",
    rf"(?P<rib>{NUMBER}) rib \((?P<h>{NUMBER}) H\s+(?P<nho>{NUMBER}) nho\)",
    rf"(?P<bgp>{NUMBER}) bgp",
    _LFIB,
)


def _section(lines: Lines, entries: str, patterns: tuple[str, ...]) -> dict[str, int]:
    values = {"entries": entries}
    for pattern in patterns:
        if row := lines.take(pattern):
            values.update(row.groupdict())
    return counts(values)


@register(OS.CISCO_IOSXE, "show ipv6 nhrp summary")
class ShowIpv6NhrpSummaryParser(
    BaseParser[ShowIpv6NhrpSummaryResult, "ShowIpv6NhrpSummaryResultWithNulls"]
):
    """Parse show ipv6 nhrp summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6NhrpSummaryResult:
        """Read the CLI output."""
        lines = report_lines(output, cls.command)
        header = lines.expect(
            rf"IPv6 NHRP cache (?P<entries>{NUMBER}) entr(?:y|ies), "
            rf"(?P<bytes>{NUMBER}) bytes"
        )
        values = header.groupdict()
        if mappings := lines.take(_MAPPINGS):
            values.update(mappings.groupdict())
        result = cast(ShowIpv6NhrpSummaryResult, counts(values))
        if remote := lines.take(rf"({NUMBER}) Remote"):
            result["remote"] = cast(Remote, _section(lines, remote[1], _REMOTE))
        if local := lines.take(rf"({NUMBER}) Local"):
            result["local"] = cast(Local, _section(lines, local[1], (_MAPPINGS, _LFIB)))
        lines.finish()
        return result
