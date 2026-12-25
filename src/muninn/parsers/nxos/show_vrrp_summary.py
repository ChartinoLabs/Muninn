"""Parse 'show vrrp summary' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vrrp_summary import ShowVrrpSummaryResultWithNulls


class GroupStats(TypedDict, total=False):
    """Configured group count and state totals."""

    total_groups: int
    init: int
    backup: int
    master: int


class Traffic(TypedDict, total=False):
    """Receive and transmit counters."""

    rx: int
    tx: int


class ShowVrrpSummaryResult(TypedDict, total=False):
    """VRRP summary counters."""

    stats: GroupStats
    intf_total: int
    total_mts: Traffic
    total_packets: Traffic


_TRAFFIC = re.compile(r"Total (MTS|Pkts): Rx: (\S+), Tx: (\S+)")
_STATES = re.compile(r"Init\s*:\s*(\S+)\s+Backup\s*:\s*(\S+)\s+Master\s*:\s*(\S+)")


def _totals(
    entry: dict[str, object], keys: tuple[str, ...], match: re.Match[str]
) -> None:
    for key, value in counts(keys, list(match.groups()), match[0]).items():
        insert(entry, key, value, match[0])


@register(OS.CISCO_NXOS, "show vrrp summary")
class ShowVrrpSummaryParser(
    BaseParser[ShowVrrpSummaryResult, "ShowVrrpSummaryResultWithNulls"]
):
    """Read VRRP totals and the group state breakdown."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> ShowVrrpSummaryResult:
        """Parse 'show vrrp summary' output."""
        result: dict[str, object] = {}
        stats: dict[str, object] = {}
        for line in lines(output, "show vrrp summary"):
            if line == "VRRP Summary":
                continue
            if match := re.fullmatch(
                r"Total Number of Groups Configured:\s*(\S+)", line
            ):
                _totals(stats, ("total_groups",), match)
            elif match := _STATES.fullmatch(line):
                _totals(stats, ("init", "backup", "master"), match)
            elif match := re.fullmatch(
                r"Number of VRRP enabled interfaces\s*:\s*(\S+)", line
            ):
                _totals(result, ("intf_total",), match)
            elif match := _TRAFFIC.fullmatch(line):
                key = "total_mts" if match[1] == "MTS" else "total_packets"
                insert(
                    result, key, counts(("rx", "tx"), [match[2], match[3]], line), line
                )
            else:
                raise ValueError(f"Invalid VRRP summary row: {line}")
        if not stats and not result:
            raise ValueError("Incomplete VRRP summary")
        if stats:
            result["stats"] = stats
        return cast(ShowVrrpSummaryResult, result)
