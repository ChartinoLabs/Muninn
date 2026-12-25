"""Parse IOS-XE 'show cdp traffic' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, counter_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cdp_traffic import ShowCdpTrafficResultWithNulls


CdpVersion = Annotated[str, SchemaDoc("CDP advertisement version number.")]


class Advertisements(TypedDict, total=False):
    """CDP advertisements for one version."""

    output: int
    input: int


class ShowCdpTrafficResult(TypedDict, total=False):
    """CDP packet, error, and per-version advertisement counters."""

    total_packets_output: int
    total_packets_input: int
    header_syntax: int
    checksum_error: int
    encapsulation_failed: int
    no_memory: int
    invalid_packet: int
    advertisements: dict[CdpVersion, Advertisements]


_COUNTERS = {
    "Total packets output": "total_packets_output",
    "Input": "total_packets_input",
    "Hdr syntax": "header_syntax",
    "Chksum error": "checksum_error",
    "Encaps failed": "encapsulation_failed",
    "No memory": "no_memory",
    "Invalid packet": "invalid_packet",
}


@register(OS.CISCO_IOSXE, "show cdp traffic")
class ShowCdpTrafficParser(
    BaseParser[ShowCdpTrafficResult, "ShowCdpTrafficResultWithNulls"]
):
    """Parse 'show cdp traffic'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CDP})

    @classmethod
    def parse(cls, output: str) -> ShowCdpTrafficResult:
        """Keep advertisement input and output separate from packet totals."""
        packets: list[str] = []
        versions: dict[str, Advertisements] = {}
        for line in cli_lines(output):
            if line == "CDP counters :":
                continue
            if match := re.match(r"CDP version (\d+) advertisements ", line):
                if match[1] in versions:
                    raise ValueError(f"Duplicate CDP version: {line}")
                labels = {f"{match[0]}output": "output", "Input": "input"}
                counts = counter_fields([line], labels)
                versions[match[1]] = cast(Advertisements, counts)
            else:
                packets.append(line)
        result = cast(ShowCdpTrafficResult, counter_fields(packets, _COUNTERS))
        if versions:
            result["advertisements"] = versions
        return result
