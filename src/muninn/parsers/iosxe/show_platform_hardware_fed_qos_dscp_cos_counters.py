"""Parse IOS-XE FED QoS DSCP and CoS counters output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_qos import numbers
from muninn.parsers.iosxe._fields import CELL, add, cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_qos_dscp_cos_counters import (
        ShowPlatformHardwareFedQosDscpCosCountersResultWithNulls,
    )


CodePoint = Annotated[str, SchemaDoc("DSCP or CoS number.")]


class Counters(TypedDict, total=False):
    """Frame and byte counts for a code point."""

    frames: int
    bytes: int


class Direction(TypedDict, total=False):
    """Counters grouped by marking."""

    dscp: dict[CodePoint, Counters]
    cos: dict[CodePoint, Counters]


class ShowPlatformHardwareFedQosDscpCosCountersResult(TypedDict, total=False):
    """Ingress and egress counter tables."""

    ingress: Direction
    egress: Direction


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed (?P<mode>active|standby) qos dscp-cos"
    r" counters interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed <mode> qos dscp-cos counters interface <interface>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware fed switch (?P<switch>[^\s|]+) qos dscp-cos"
    r" counters interface (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*)",
    doc_template=(
        "show platform hardware fed switch <switch> qos dscp-cos counters"
        " interface <interface>"
    ),
)
class ShowPlatformHardwareFedQosDscpCosCountersParser(
    BaseParser[
        ShowPlatformHardwareFedQosDscpCosCountersResult,
        "ShowPlatformHardwareFedQosDscpCosCountersResultWithNulls",
    ]
):
    """Parse FED QoS DSCP and CoS counters output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedQosDscpCosCountersResult:
        """Read the reported QoS DSCP and CoS counters data."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect(r"Frames +Bytes")
        result: dict[str, dict[str, dict[str, Counters]]] = {}
        while lines.rows:
            row = lines.expect(r"(Ingress|Egress) +(DSCP|COS)(\d+)( +.*)?")
            tail = row[4] or ""
            cells = re.findall(CELL, tail)
            if len(cells) == 1:
                # Frames is left-aligned immediately after the code point.
                cells.insert(0 if tail.startswith("  ") else 1, "")
            table = result.setdefault(row[1].lower(), {}).setdefault(row[2].lower(), {})
            entry = numbers(row[0], "frames bytes", cells)
            add(table, row[3], cast(Counters, entry), row[0])
        if not result:
            raise ValueError("Missing DSCP and CoS counters")
        return cast(ShowPlatformHardwareFedQosDscpCosCountersResult, result)
