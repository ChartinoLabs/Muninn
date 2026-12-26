"""Parse IOS-XE crypto utilization by interval."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    cli_lines,
    counter_value,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_crypto_device_utilization import (
        ShowPlatformHardwareCryptoDeviceUtilizationResultWithNulls,
    )

Interval = Annotated[str, SchemaDoc("Measurement interval, such as 5_min.")]


class UtilizationEntry(TypedDict):
    """Crypto utilization and packet counts for one interval."""

    utilization_pct: NotRequired[int]
    decrypt_packets: NotRequired[int]
    encrypt_packets: NotRequired[int]


class ShowPlatformHardwareCryptoDeviceUtilizationResult(TypedDict):
    """Past crypto utilization."""

    intervals: dict[Interval, UtilizationEntry]


@register(OS.CISCO_IOSXE, "show platform hardware crypto-device utilization")
class ShowPlatformHardwareCryptoDeviceUtilizationParser(
    BaseParser[
        ShowPlatformHardwareCryptoDeviceUtilizationResult,
        "ShowPlatformHardwareCryptoDeviceUtilizationResultWithNulls",
    ]
):
    """Parse crypto utilization by interval."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareCryptoDeviceUtilizationResult:
        """Read crypto utilization by interval."""
        lines = cli_lines(output)
        if not lines or lines[0] != "Past crypto device utilization:":
            raise ValueError(f"Expected crypto utilization: {lines[:1]}")
        intervals: dict[str, UtilizationEntry] = {}
        for heading, rows in blocks(
            lines[1:], rf"(\d+) min \(percentage\)\s*:\s*({NUMBER})%?"
        ):
            entry = UtilizationEntry()
            if (pct := counter_value(heading[2], heading[0])) is not None:
                entry["utilization_pct"] = pct
            for line in rows:
                if not (
                    match := re.fullmatch(r"\((decrypt|encrypt) pkt\)\s*:\s*(.+)", line)
                ):
                    raise ValueError(f"Invalid crypto counter: {line}")
                if (value := counter_value(match[2], line)) is not None:
                    add(cast(dict[str, int], entry), match[1] + "_packets", value, line)
            add(intervals, heading[1] + "_min", entry, heading[0])
        if not intervals:
            raise ValueError("Missing crypto intervals")
        return {"intervals": intervals}
