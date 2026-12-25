"""Parse IOS-XE show ip prefix-list detail output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ip_prefix_list import PrefixEntry, PrefixListName
from muninn.parsers.iosxe._fhs import NUMBER, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import AddressFamily, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_prefix_list_detail import (
        ShowIpPrefixListDetailResultWithNulls,
    )


class DetailedEntry(PrefixEntry):
    """Sequence match criteria and use counts."""

    hit_count: NotRequired[int]
    refcount: NotRequired[int]


class PrefixList(TypedDict):
    """Printed list totals and individual sequences."""

    count: NotRequired[int]
    range_entries: NotRequired[int]
    sequence_start: NotRequired[int]
    sequence_end: NotRequired[int]
    refcount: NotRequired[int]
    entries: dict[SequenceNumber, DetailedEntry]


class ShowIpPrefixListDetailResult(TypedDict):
    """Last changed list and prefix lists by address family."""

    last_deletion_insertion: NotRequired[str]
    address_families: dict[AddressFamily, dict[PrefixListName, PrefixList]]


def _list(lines: Lines) -> PrefixList:
    row = lines.expect(
        rf"count: ({NUMBER}), range entries: ({NUMBER}), "
        rf"sequences: ({NUMBER}) - ({NUMBER}), refcount: ({NUMBER})"
    )
    info = PrefixList(entries={})
    keys = ("count", "range_entries", "sequence_start", "sequence_end", "refcount")
    for key, value in zip(keys, row.groups(), strict=True):
        if value.isdecimal():
            cast(dict[str, int], info)[key] = int(value)
    while match := lines.take(
        rf"seq (\d+) (\S+) (\S+/\d+)(?: ge ({NUMBER}))?(?: le ({NUMBER}))? "
        rf"\(hit count: ({NUMBER}), refcount: ({NUMBER})\)"
    ):
        entry = DetailedEntry(seq=int(match[1]), action=match[2], network=match[3])
        for key, value in zip(
            ("ge", "le", "hit_count", "refcount"), match.groups()[3:], strict=True
        ):
            if value and value.isdecimal():
                cast(dict[str, int], entry)[key] = int(value)
        add(info["entries"], match[1], entry, match[0])
    if info.get("count") != 0 and not info["entries"]:
        raise ValueError(f"Missing sequences: {lines.next_line or row[0]}")
    return info


@register(OS.CISCO_IOSXE, "show ipv6 prefix-list detail")
@register(OS.CISCO_IOSXE, "show ip prefix-list detail")
class ShowIpPrefixListDetailParser(
    BaseParser[ShowIpPrefixListDetailResult, "ShowIpPrefixListDetailResultWithNulls"]
):
    """Parse show ip prefix-list detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpPrefixListDetailResult:
        """Read the CLI output."""
        lines = report_lines(output, r"show (?:ip|ipv6) prefix-list detail")
        result = ShowIpPrefixListDetailResult(address_families={})
        if name := lines.value(r"Prefix-list with the last deletion/insertion: (.+)"):
            result["last_deletion_insertion"] = name
        while lines.next_line:
            header = lines.expect(r"(ip|ipv6) prefix-list (\S+):")
            add(
                result["address_families"].setdefault(header[1], {}),
                header[2],
                _list(lines),
                header[0],
            )
        if not result["address_families"]:
            raise ValueError("Missing prefix lists")
        return result
