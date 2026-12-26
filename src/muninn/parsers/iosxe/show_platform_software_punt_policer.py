"""Parse IOS-XE punt policer configuration and packet counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER as COUNT
from ._fields import CELL, add, cli_lines
from ._security import Lines, counters, has_value, table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_punt_policer import (
        ShowPlatformSoftwarePuntPolicerResultWithNulls,
    )


PuntCause = Annotated[str, SchemaDoc("Punt cause number.")]


class Policer(TypedDict, total=False):
    """Configuration and counters for one priority."""

    config_rate_pps: int
    conform_packets: int
    dropped_packets: int
    config_burst_packets: int
    config_alert: str


class Cause(TypedDict):
    """Normal and high priority policers for a punt cause."""

    description: NotRequired[str]
    normal: Policer
    high: Policer


class ShowPlatformSoftwarePuntPolicerResult(TypedDict):
    """Punt cause descriptions and policers."""

    punt_causes: dict[PuntCause, Cause]


def _policer(values: tuple[str, ...], line: str) -> Policer:
    rate, conform, dropped, burst, alert = values
    entry = cast(
        Policer,
        counters(
            line,
            config_rate_pps=rate,
            conform_packets=conform,
            dropped_packets=dropped,
            config_burst_packets=burst,
        ),
    )
    if has_value(alert):
        entry["config_alert"] = alert
    return entry


_ROW = re.compile(
    r"\s*(\d+)\s+(\S.*?)\s{2,}" + rf"({COUNT})\s+" * 8 + rf"({CELL})\s+({CELL})"
)


def _row(line: str, heading: str) -> tuple[str, str, tuple[str, ...]]:
    """Use the first Normal column to separate a sparse row from its description."""
    if match := _ROW.fullmatch(line):
        return match[1], match[2], match.groups()[2:]
    start = heading.index("Normal")
    cause, _, description = line[:start].strip().partition(" ")
    if not cause.isdecimal() or not line[start:].strip():
        raise ValueError(f"Invalid punt cause: {line}")
    try:
        cells = table_fields(line[start:], heading[start:])
    except ValueError as exc:
        raise ValueError(f"Invalid punt cause: {line}") from exc
    return cause, description.strip(), tuple(cell or "-" for cell in cells)


@register(OS.CISCO_IOSXE, "show platform software punt-policer")
class ShowPlatformSoftwarePuntPolicerParser(
    BaseParser[
        ShowPlatformSoftwarePuntPolicerResult,
        "ShowPlatformSoftwarePuntPolicerResultWithNulls",
    ]
):
    """Parse punt policer configuration and packet counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwarePuntPolicerResult:
        """Read punt policer configuration and packet counters."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.expect("Per Punt-Cause Policer Configuration and Packet Counters")
        lines.expect(
            r"Punt\s+Config Rate\(pps\)\s+Conform Packets\s+Dropped Packets"
            r"\s+Config Burst\(pkts\)\s+Config Alert"
        )
        heading = lines.expect(r"Cause\s+Description" + r"\s+Normal\s+High" * 5)
        lines.expect("-+")
        result = ShowPlatformSoftwarePuntPolicerResult(punt_causes={})
        for line in lines.rows:
            cause, description, values = _row(line, heading[0])
            entry = Cause(
                normal=_policer(values[::2], line),
                high=_policer(values[1::2], line),
            )
            if has_value(description):
                entry["description"] = description
            add(result["punt_causes"], cause, entry, line)
        if not result["punt_causes"]:
            raise ValueError("No punt causes found")
        return result
