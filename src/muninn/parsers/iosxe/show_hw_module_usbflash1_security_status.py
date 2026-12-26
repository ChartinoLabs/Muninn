"""Parse IOS-XE show hw-module usbflash1 switch <switch> security status output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hw_module_usbflash1_security_status import (
        ShowHwModuleUsbflash1SecurityStatusResultWithNulls,
    )


class Switch(TypedDict):
    """Authentication state when reported for this switch."""

    usb_authentication_status: NotRequired[str]


class ShowHwModuleUsbflash1SecurityStatusResult(TypedDict):
    """USB authentication status by switch number."""

    switches: dict[SwitchNumber, Switch]


@register(OS.CISCO_IOSXE, "show hw-module usbflash1 security status")
@register(
    OS.CISCO_IOSXE,
    r"show hw-module usbflash1 switch (?P<switch>\d+) security status",
    doc_template="show hw-module usbflash1 switch <switch> security status",
)
class ShowHwModuleUsbflash1SecurityStatusParser(
    BaseParser[
        ShowHwModuleUsbflash1SecurityStatusResult,
        "ShowHwModuleUsbflash1SecurityStatusResultWithNulls",
    ]
):
    """Parse show hw-module usbflash1 switch <switch> security status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowHwModuleUsbflash1SecurityStatusResult:
        """Read show hw-module usbflash1 switch <switch> security status output."""
        lines = Lines(
            command_body(
                output, r"show hw-module usbflash1 (?:switch \d+ )?security status"
            )
        )
        lines.expect(r"Switch#\s+USB Authentication Status")
        lines.expect("-+")
        switches: dict[str, Switch] = {}
        while lines.rows:
            row = lines.expect(r"(\d+)(?:\s+(.+))?")
            switch = Switch()
            if row[2] and has_value(row[2]):
                switch["usb_authentication_status"] = row[2]
            add(switches, row[1], switch, row[0])
        if not switches:
            raise ValueError("Missing USB authentication rows")
        return {"switches": switches}
