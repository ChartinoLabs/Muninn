"""Parse IOS-XE IPv6 PIM MDT send lists."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, absent, rows
from muninn.parsers.iosxe._multicast import CELL, counter
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_pim_mdt_send import (
        ShowIpv6PimMdtSendResultWithNulls,
    )


class MdtEntry(TypedDict, total=False):
    """MDT-data group or number and its reference count."""

    mdt_group: str
    ref_count: int


class ShowIpv6PimMdtSendResult(TypedDict):
    """MDT send lists by VRF, multicast group, and source."""

    vrfs: dict[VrfName, dict[GroupAddress, dict[SourceAddress, MdtEntry]]]


_HEADER = "(source, group) MDT-data group/num ref_count"
_ROW = re.compile(
    rf" *\(({ADDRESS}),\s*({ADDRESS})\) +(?P<mdt_group>{CELL})"
    rf"(?: +(?P<ref_count>{CELL}))?"
)


def _entry(match: re.Match[str], count_column: int) -> MdtEntry:
    # A single value can be in either column on the final physical line.
    line = match.string
    position = match.start("mdt_group") - line.rfind("\n") - 1
    group, count = match["mdt_group"], match["ref_count"]
    if count is None and position >= count_column:
        group, count = "", group
    entry = MdtEntry()
    if not absent(group):
        if not re.fullmatch(rf"{IPV4_ADDRESS}|\d+", group):
            raise ValueError(f"Invalid MDT group: {line}")
        entry["mdt_group"] = group
    if (value := counter(count or "", line)) is not None:
        entry["ref_count"] = value
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 pim vrf (?P<vrf>[^\s|]+) mdt send",
    doc_template="show ipv6 pim vrf <vrf> mdt send",
)
@register(OS.CISCO_IOSXE, "show ipv6 pim mdt send")
class ShowIpv6PimMdtSendParser(
    BaseParser[ShowIpv6PimMdtSendResult, "ShowIpv6PimMdtSendResultWithNulls"]
):
    """Parse show ipv6 pim mdt send."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6PimMdtSendResult:
        """Join each wrapped source and group before parsing its MDT entry."""
        vrfs: dict[str, dict[str, dict[str, MdtEntry]]] = {}
        groups = None
        lines = iter(rows(output, aligned=True))
        count_column = 0
        for line in lines:
            if line.endswith(","):
                line += "\n" + next(lines, "")
            if match := re.fullmatch(
                r"MDT-data send list for VRF: (\S+)", line.strip()
            ):
                if match[1] in vrfs:
                    raise ValueError(f"Duplicate MDT send list: {line}")
                heading = next(lines, "")
                if " ".join(heading.split()) != _HEADER:
                    raise ValueError(f"Invalid MDT send heading: {heading}")
                count_column = heading.index("ref_count")
                groups = vrfs[match[1]] = {}
            elif groups is not None and (match := _ROW.fullmatch(line)):
                sources = groups.setdefault(match[2], {})
                if match[1] in sources:
                    raise ValueError(f"Duplicate MDT send entry: {line}")
                sources[match[1]] = _entry(match, count_column)
            else:
                raise ValueError(f"Invalid MDT send row: {line}")
        if not all(vrfs.values()):
            raise ValueError("Missing MDT send entries")
        return {"vrfs": vrfs}
