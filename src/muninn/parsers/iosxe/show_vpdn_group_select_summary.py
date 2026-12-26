"""Parse IOS-XE show vpdn group-select summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._bng import AlignedLines, columns
from ._cli import PLACEHOLDER
from ._fields import CELL, add, is_placeholder
from ._l2vpn import match_columns

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vpdn_group_select_summary import (
        ShowVpdnGroupSelectSummaryResultWithNulls,
    )

GroupName = Annotated[str, SchemaDoc("VPDN group name.")]


class GroupEntry(TypedDict):
    """Group selection parameters."""

    remote_name: NotRequired[str]
    source_ip: NotRequired[str]
    protocol: NotRequired[str]
    direction: NotRequired[str]


class ShowVpdnGroupSelectSummaryResult(TypedDict):
    """Groups with and without an explicit VRF."""

    groups: NotRequired[dict[GroupName, GroupEntry]]
    vrfs: NotRequired[dict[VrfName, dict[GroupName, GroupEntry]]]


_ROW = (
    rf"\s*(\S+)\s+({CELL})\s+(?P<remote_name>{CELL})\s+"
    rf"(?P<source_ip>{IPV4_ADDRESS}|{PLACEHOLDER})\s+"
    rf"(?P<protocol>{CELL})\s+(?P<direction>{CELL})"
)


@register(OS.CISCO_IOSXE, "show vpdn group-select summary")
class ShowVpdnGroupSelectSummaryParser(
    BaseParser[
        ShowVpdnGroupSelectSummaryResult, "ShowVpdnGroupSelectSummaryResultWithNulls"
    ]
):
    """Parse show vpdn group-select summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowVpdnGroupSelectSummaryResult:
        """Read the reported entries."""
        lines = AlignedLines(output, "show vpdn group-select summary")
        header = lines.expect(
            r"VPDN Group\s+Vrf\s+Remote Name\s+Source-IP\s+Protocol\s+Direction"
        )
        starts = [
            header[0].index(label)
            for label in (
                "VPDN Group",
                "Vrf",
                "Remote Name",
                "Source-IP",
                "Protocol",
                "Direction",
            )
        ]
        result = ShowVpdnGroupSelectSummaryResult()
        while lines.rows:
            line = lines.rows.popleft().rstrip()
            positions = starts
            if len(line) >= starts[1] and len(line.split()) == 1 and lines.rows:
                continuation = lines.rows.popleft().rstrip()
                if not continuation.startswith(" " * starts[1]):
                    raise ValueError(f"Missing continuation for group: {line}")
                positions = [0, *(len(line) + pos for pos in starts[1:])]
                line += continuation
            row = match_columns(re.compile(_ROW), line, positions)
            entry = cast(GroupEntry, columns(row))
            vrf = row[2]
            if vrf and not is_placeholder(vrf):
                groups = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                groups = result.setdefault("groups", {})
            add(groups, row[1], entry, row[0])
        if not result:
            raise ValueError("Missing VPDN groups")
        return result
