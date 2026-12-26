"""Parse IOS-XE show hardware hardware-led-state."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._routing import add, interface
from ._security import Lines, has_value
from .show_hardware_led import LedName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hardware_hardware_led_state import (
        ShowHardwareHardwareLedStateResultWithNulls,
    )


class InterfaceLed(TypedDict):
    """Port state with an optional media indication."""

    state: NotRequired[str]
    media: NotRequired[str]


class ShowHardwareHardwareLedStateResult(TypedDict):
    """Front panel and individual port states."""

    leds: dict[LedName, str]
    interfaces: dict[InterfaceName, InterfaceLed]


@register(OS.CISCO_IOSXE, "show hardware hardware-led-state")
class ShowHardwareHardwareLedStateParser(
    BaseParser[
        ShowHardwareHardwareLedStateResult,
        "ShowHardwareHardwareLedStateResultWithNulls",
    ]
):
    """Read panel LEDs followed by one line per port."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowHardwareHardwareLedStateResult:
        """Preserve media labels separately from colors."""
        lines = Lines(output, cls.command)
        leds: dict[str, str] = {}
        ports: dict[str, InterfaceLed] = {}
        while row := lines.take(r"([A-Z][A-Z0-9-]*):\s+(\S+)"):
            if has_value(row[2]):
                add(leds, row[1], row[2], row[0])
        # Do not consume the next port when two successive states are blank.
        pattern = (
            rf"({INTERFACE_NAME})"
            rf"(?:\s+(?!{INTERFACE_NAME}$)([^\s()]+)(?:\(([^)]+)\))?)?"
        )
        while lines.rows:
            row = lines.client(pattern)
            if not row:
                raise ValueError(f"Invalid port LED: {lines.next_line}")
            port: InterfaceLed = {}
            if has_value(row[2]):
                port["state"] = row[2]
            if has_value(row[3]):
                port["media"] = row[3]
            add(ports, interface(row[1]), port, row[0])
        if not leds or not ports:
            raise ValueError("Missing panel or interface LEDs")
        return {"leds": leds, "interfaces": ports}
