"""Parse IOS-XE show aaa cache group output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import ClientMac, Lines
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_aaa_cache_group import ShowAaaCacheGroupResultWithNulls


class CacheEntry(TypedDict):
    """Authentication cache entry for one MAC address."""

    profile_name: NotRequired[str]
    user_name: NotRequired[str]
    timeout: NotRequired[str | int]


class IosdCache(TypedDict):
    """Exact match lookup in the IOSD profile database."""

    profile_db: str
    entries: dict[ClientMac, CacheEntry]


class SmdCache(TypedDict):
    """SMD cache entries and the independently reported total."""

    entries: dict[ClientMac, CacheEntry]
    total_entries: NotRequired[int]


class ShowAaaCacheGroupResult(TypedDict):
    """AAA authentication caches by process."""

    iosd: NotRequired[IosdCache]
    smd: NotRequired[SmdCache]


def _entry(lines: Lines) -> CacheEntry:
    entry = CacheEntry()
    if profile := lines.value(r"Profile Name:\s*(.+)"):
        entry["profile_name"] = profile
    if user := lines.value(r"User Name:\s*(.+)"):
        entry["user_name"] = user
    if timeout := lines.value(r"Timeout:\s*(.+)"):
        entry["timeout"] = int(timeout) if timeout.isdecimal() else timeout
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show aaa cache group (?P<group>[^\s|]+) profile (?P<profile>[^\s|]+)",
    doc_template="show aaa cache group <group> profile <profile>",
)
@register(
    OS.CISCO_IOSXE,
    r"show aaa cache group (?P<group>[^\s|]+) all",
    doc_template="show aaa cache group <group> all",
)
class ShowAaaCacheGroupParser(
    BaseParser[ShowAaaCacheGroupResult, "ShowAaaCacheGroupResultWithNulls"]
):
    """Parse show aaa cache group on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowAaaCacheGroupResult:
        """Read the CLI output."""
        lines = Lines(output, r"show aaa cache group \S+ (?:all|profile \S+)")
        lines.take("-+")
        result = ShowAaaCacheGroupResult()
        if lines.take("IOSD AAA Auth Cache entries:"):
            db = lines.expect(r"Entries in Profile dB (\S+) for exact match:")
            lines.expect("No entries found in Profile dB")
            result["iosd"] = IosdCache(profile_db=db[1], entries={})
            lines.take("-+")
            if not lines.next_line:
                return result
        lines.expect("SMD AAA Auth Cache entries:")
        smd = SmdCache(entries={})
        result["smd"] = smd
        while row := lines.take(rf"MAC ADDR:\s*({MAC_ADDRESS})"):
            if row[1] in smd["entries"]:
                raise ValueError(f"Duplicate cache entry: {row[0]}")
            smd["entries"][row[1]] = _entry(lines)
        if (total := lines.number("Total number of Cache entries is (.+)")) is not None:
            smd["total_entries"] = total
        lines.take("-+")
        lines.finish()
        if not smd["entries"] and smd.get("total_entries") != 0:
            raise ValueError("No SMD cache entries")
        return result
