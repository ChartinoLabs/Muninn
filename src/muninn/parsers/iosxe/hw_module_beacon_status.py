"""Parse IOS-XE hardware module beacon status replies."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.hw_module_beacon_status import (
        HwModuleBeaconStatusResultWithNulls,
    )


class HwModuleBeaconStatusResult(TypedDict):
    """LED state or color reported for the requested component."""

    beacon_status: str


@register(
    OS.CISCO_IOSXE,
    r"hw-module beacon switch (?P<switch>\d+) slot (?P<slot>\d+) "
    r"port (?P<port>\d+) status",
    doc_template="hw-module beacon switch <switch> slot <slot> port <port> status",
)
@register(
    OS.CISCO_IOSXE,
    r"hw-module beacon slot (?P<slot>\d+) port (?P<port>\d+) status",
    doc_template="hw-module beacon slot <slot> port <port> status",
)
@register(
    OS.CISCO_IOSXE,
    r"hw-module beacon RP (?P<supervisor>[^\s|]+) status",
    doc_template="hw-module beacon RP <supervisor> status",
)
@register(
    OS.CISCO_IOSXE,
    r"hw-module beacon slot (?P<slot>\d+) status",
    doc_template="hw-module beacon slot <slot> status",
)
@register(
    OS.CISCO_IOSXE,
    r"hw-module beacon fan-tray (?P<tray>\d+) status",
    doc_template="hw-module beacon fan-tray <tray> status",
)
@register(OS.CISCO_IOSXE, "hw-module beacon fan-tray status")
class HwModuleBeaconStatusParser(
    BaseParser[HwModuleBeaconStatusResult, "HwModuleBeaconStatusResultWithNulls"]
):
    """Read the single beacon status line with or without a label."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> HwModuleBeaconStatusResult:
        """Keep multiword LED colors intact."""
        lines = Lines(command_body(output, r"hw-module beacon [^|]+ status"))
        row = lines.expect(r"(?:Fantray Beacon LED:\s+|BEACON\s+)?([^:#>]+)")
        lines.finish()
        if row[0] == "BEACON" or is_placeholder(row[1]):
            raise ValueError(f"Missing beacon status: {row[0]}")
        return {"beacon_status": row[1]}
