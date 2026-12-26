"""Parse IOS-XE SD-WAN multicast replicators."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER as COUNT
from ._fields import add, cli_lines
from ._l2vpn import match_columns
from ._security import Lines, counters
from .show_sdwan_bfd_sessions import SystemIp

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_sdwan_multicast_replicators import (
        ShowPlatformSoftwareSdwanMulticastReplicatorsResultWithNulls,
    )


class Replicator(TypedDict, total=False):
    """Selection marker and metrics for one replicator."""

    selected: bool
    preference: int
    route_count: int
    threshold: int
    distance_km: int


class ShowPlatformSoftwareSdwanMulticastReplicatorsResult(TypedDict):
    """Replicators by system IP and selection counters."""

    replicators: dict[SystemIp, Replicator]
    selected_replicator_changes: NotRequired[int]
    overloaded_replicator_selects: NotRequired[int]


@register(
    OS.CISCO_IOSXE,
    r"show platform software sdwan multicast replicators vrf (?P<vrf>\d+)",
    doc_template="show platform software sdwan multicast replicators vrf <vrf>",
)
class ShowPlatformSoftwareSdwanMulticastReplicatorsParser(
    BaseParser[
        ShowPlatformSoftwareSdwanMulticastReplicatorsResult,
        "ShowPlatformSoftwareSdwanMulticastReplicatorsResultWithNulls",
    ]
):
    """Parse SD-WAN multicast replicators."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSdwanMulticastReplicatorsResult:
        """Read SD-WAN multicast replicators."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect(r"Multicast Replicators \(> - Selected\):")
        heading = lines.expect(
            r"System IP\s+Preference\s+Route Count\s+Threshold\s+Distance \(KM\)"
        )
        result = ShowPlatformSoftwareSdwanMulticastReplicatorsResult(replicators={})
        starts = [0, *(m.end() for m in re.finditer(r"\s{2,}", heading[0]))]
        pattern = re.compile(rf"(>?)({IPV4_ADDRESS})" + rf"\s+({COUNT})" * 4)
        while re.match(rf">?{IPV4_ADDRESS}", lines.next_line):
            row = match_columns(pattern, lines.rows.popleft(), starts)
            entry = cast(
                Replicator,
                counters(
                    row[0],
                    preference=row[3],
                    route_count=row[4],
                    threshold=row[5],
                    distance_km=row[6],
                ),
            )
            if row[1]:
                entry["selected"] = True
            add(result["replicators"], row[2], entry, row[0])
        if (
            changes := lines.number(r"Selected Replicator Changes\s*:\s*(.+)")
        ) is not None:
            result["selected_replicator_changes"] = changes
        if (
            selects := lines.number(r"Overloaded Replicator Selects\s*:\s*(.+)")
        ) is not None:
            result["overloaded_replicator_selects"] = selects
        lines.finish()
        if not result["replicators"]:
            raise ValueError("Missing replicators")
        return result
