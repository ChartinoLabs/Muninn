"""Parse IOS-XE 'show ip nhrp summary' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, command_body
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nhrp_summary import (
        ShowIpNhrpSummaryResultWithNulls,
    )


class CacheCounts(TypedDict, total=False):
    """Entry counts by type."""

    entries: int
    static: int
    dynamic: int
    incomplete: int


class LocalCounts(CacheCounts, total=False):
    """Local entry counts."""

    lfib: int


class RemoteCounts(LocalCounts, total=False):
    """Remote entries and their forwarding and routing counts."""

    nhop: int
    bfd: int
    default: int
    temporary: int
    route: int
    rib: int
    h: int
    nho: int
    bgp: int


class ShowIpNhrpSummaryResult(CacheCounts, total=False):
    """Cache totals and the remote and local breakdowns."""

    bytes: int
    remote: RemoteCounts
    local: LocalCounts


_TYPES = (
    rf"(?P<static>{NUMBER}) static (?P<dynamic>{NUMBER}) dynamic "
    rf"(?P<incomplete>{NUMBER}) incomplete"
)
_LFIB = rf"(?P<lfib>{NUMBER}) lfib"
_CACHE = (
    rf"IP NHRP cache (?P<entries>{NUMBER}) entr(?:y|ies), (?P<bytes>{NUMBER}) bytes",
    _TYPES,
)
_REMOTE = (
    rf"(?P<entries>{NUMBER}) Remote",
    _TYPES,
    rf"(?P<nhop>{NUMBER}) nhop (?P<bfd>{NUMBER}) bfd",
    rf"(?P<default>{NUMBER}) default (?P<temporary>{NUMBER}) temporary",
    rf"(?P<route>{NUMBER}) route",
    rf"(?P<rib>{NUMBER}) rib \((?P<h>{NUMBER}) H (?P<nho>{NUMBER}) nho\)",
    rf"(?P<bgp>{NUMBER}) bgp",
    _LFIB,
)
_LOCAL = (rf"(?P<entries>{NUMBER}) Local", _TYPES, _LFIB)


def _counts(lines: Lines, patterns: tuple[str, ...]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for index, pattern in enumerate(patterns):
        match = lines.expect(pattern) if index == 0 else lines.take(pattern)
        if match:
            counts.update(
                {k: int(v) for k, v in match.groupdict().items() if v.isdecimal()}
            )
    return counts


@register(OS.CISCO_IOSXE, "show ip nhrp summary")
class ShowIpNhrpSummaryParser(
    BaseParser[ShowIpNhrpSummaryResult, "ShowIpNhrpSummaryResultWithNulls"]
):
    """Parse NHRP cache totals."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpNhrpSummaryResult:
        """Read the repeated type counts in their respective sections."""
        body = command_body(output, cls.command)
        lines = Lines("\n".join(" ".join(line.split()) for line in body.splitlines()))
        result: dict[str, object] = {**_counts(lines, _CACHE)}
        for section, patterns in (("remote", _REMOTE), ("local", _LOCAL)):
            if lines.next_line.endswith(" " + section.title()):
                result[section] = _counts(lines, patterns)
        lines.finish()
        return cast(ShowIpNhrpSummaryResult, result)
