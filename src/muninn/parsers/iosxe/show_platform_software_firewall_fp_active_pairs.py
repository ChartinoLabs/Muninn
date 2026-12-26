"""Parse IOS-XE firewall zone pairs."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import wrapped_rows
from muninn.parsers.iosxe._fields import CELL, add, cli_lines, is_placeholder
from muninn.parsers.iosxe._inspect import ZonePairName
from muninn.parsers.iosxe._isis import aligned_row
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_firewall_fp_active_pairs import (
        ShowPlatformSoftwareFirewallFpActivePairsResultWithNulls,
    )


class ZonePairEntry(TypedDict, total=False):
    """Endpoints and object identifier of a firewall zone pair."""

    source_zone: str
    destination_zone: str
    obj_id: int


class ShowPlatformSoftwareFirewallFpActivePairsResult(TypedDict):
    """Forwarding processor zone pairs by name."""

    zone_pairs: dict[ZonePairName, ZonePairEntry]


@register(OS.CISCO_IOSXE, "show platform software firewall fp active pairs")
class ShowPlatformSoftwareFirewallFpActivePairsParser(
    BaseParser[
        ShowPlatformSoftwareFirewallFpActivePairsResult,
        "ShowPlatformSoftwareFirewallFpActivePairsResultWithNulls",
    ]
):
    """Parse firewall zone pairs on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFirewallFpActivePairsResult:
        """Read the directional zone pairs."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.expect(r"Zone-Pair Name\s+Source Zone\s+Destination Zone\s+Obj-id")
        lines.expect(SEPARATOR_DASH)
        pairs: dict[str, ZonePairEntry] = {}
        pattern = re.compile(rf"(\S+)\s+({CELL})\s+({CELL})\s+{NUMBER}")
        rows = ((line, [0, 24, 48, 72]) for line in lines.rows)
        for line, starts in wrapped_rows(rows, 1, 2, 3):
            row = pattern.fullmatch(line) or pattern.fullmatch(
                aligned_row(line, pattern, starts)
            )
            if (
                not row
                or is_placeholder(row[1])
                or (" " not in line and (len(line) < starts[-1] or not line.strip("-")))
            ):
                raise ValueError(f"Invalid zone pair: {line}")
            pair: ZonePairEntry = {}
            if not is_placeholder(row[2]):
                pair["source_zone"] = row[2]
            if not is_placeholder(row[3]):
                pair["destination_zone"] = row[3]
            if row[4]:
                pair["obj_id"] = int(row[4])
            add(pairs, row[1], pair, line)
        if not pairs:
            raise ValueError("Missing firewall zone pairs")
        return {"zone_pairs": pairs}
