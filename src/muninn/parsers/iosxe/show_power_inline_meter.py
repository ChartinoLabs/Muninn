"""Parse IOS-XE show power inline meter output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._switching import interface_key, table_rows
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_power_inline_meter import (
        ShowPowerInlineMeterResultWithNulls,
    )


class Meter(TypedDict):
    """Meter timestamp, hourly reading, and ordered five-minute buckets."""

    meter_update_time: str
    hourly_metered_value_watt_seconds: NotRequired[int]
    five_minute_buckets_watt_seconds: NotRequired[list[int]]


class ShowPowerInlineMeterResult(TypedDict):
    """Energy meters by interface."""

    interfaces: dict[InterfaceName, Meter]


_HEADINGS = (
    "Interface Meter Update Hourly Metered Metered Energy in WattSec (5min Buckets)",
    "Time Value (WattSec)",
)
_ROW = re.compile(
    rf"({INTERFACE_NAME})\s+(\d+-\d+-\d+ \d+:\d+:\d+ \S+)(?:\s+{NUMBER})?"
    rf"(?:\s+(?:(\d+(?:-\d+){{11}})|{PLACEHOLDER}))?"
)


@register(OS.CISCO_IOSXE, "show power inline meter")
class ShowPowerInlineMeterParser(
    BaseParser[ShowPowerInlineMeterResult, "ShowPowerInlineMeterResultWithNulls"]
):
    """Parse show power inline meter output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.POE, ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPowerInlineMeterResult:
        """Extract the reported values."""
        interfaces: dict[str, Meter] = {}
        for row in table_rows(output, _HEADINGS, _ROW):
            name = interface_key(row, interfaces)
            meter = Meter(meter_update_time=row[2])
            if row[3]:
                meter["hourly_metered_value_watt_seconds"] = int(row[3])
            if row[4]:
                meter["five_minute_buckets_watt_seconds"] = [
                    int(item) for item in row[4].split("-")
                ]
            interfaces[name] = meter
        if not interfaces:
            raise ValueError("Missing inline power meters")
        return {"interfaces": interfaces}
