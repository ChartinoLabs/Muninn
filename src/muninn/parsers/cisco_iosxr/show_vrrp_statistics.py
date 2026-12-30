"""Parse IOS-XR show vrrp statistics output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import integers
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_vrrp_statistics import (
        ShowVrrpStatisticsResultWithNulls,
    )


class InvalidPackets(TypedDict, total=False):
    """Invalid VRRP packet counters."""

    invalid_checksum: int
    unknown_unsupported_versions: int
    invalid_vrid: int
    too_short: int


class Protocol(TypedDict):
    """VRRP protocol counters."""

    transitions_to_master: int


class Packets(TypedDict, total=False):
    """Advertisement and error counters."""

    total_received: int
    adverts_sent: int
    bad_ttl: int
    short_packets: int
    failed_authentication: int
    unknown_authentication: int
    conflicting_authentication: int
    unknown_type_field: int
    conflicting_advertise_time: int
    conflicting_addresses: int
    received_with_zero_priority: int
    sent_with_zero_priority: int
    mcast_packet_in_ucast_mode: int


class ShowVrrpStatisticsResult(TypedDict):
    """Counters grouped by the three VRRP headings."""

    invalid_packets: InvalidPackets
    protocol: NotRequired[Protocol]
    packets: Packets


def _counters(lines: Lines, fields: frozenset[str]) -> dict[str, int]:
    counters: dict[str, int] = {}
    seen: set[str] = set()
    while row := lines.take(r"(.+?):\s+(.+)"):
        key = re.sub(r"[ /]", "_", row[1].lower())
        if key not in fields or key in seen:
            raise ValueError(row[0])
        seen.add(key)
        counters.update(integers(row[0], **{key: row[2]}))
    if not seen:
        raise ValueError(lines.line or "No VRRP counters")
    return counters


@register(OS.CISCO_IOSXR, "show vrrp statistics")
class ShowVrrpStatisticsParser(
    BaseParser[ShowVrrpStatisticsResult, "ShowVrrpStatisticsResultWithNulls"]
):
    """Parse show vrrp statistics on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> ShowVrrpStatisticsResult:
        """Return vrrp statistics data from the CLI output."""
        lines = Lines(without_prompt(output))
        lines.require("Invalid packets:")
        invalid = _counters(lines, InvalidPackets.__optional_keys__)
        master = None
        if lines.take("Protocol:"):
            master = lines.require(r"Transitions to Master\s+(.+)")
        lines.require("Packets:")
        result = ShowVrrpStatisticsResult(
            invalid_packets=cast(InvalidPackets, invalid),
            packets=cast(Packets, _counters(lines, Packets.__optional_keys__)),
        )
        if master and (
            protocol := integers(master[0], transitions_to_master=master[1])
        ):
            result["protocol"] = cast(Protocol, protocol)
        if lines.line:
            raise ValueError(lines.line)
        return result
