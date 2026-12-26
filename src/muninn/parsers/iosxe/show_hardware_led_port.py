"""Parse IOS-XE show hardware led port."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.tags import ParserTag

from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hardware_led_port import (
        ShowHardwareLedPortResultWithNulls,
    )


class ShowHardwareLedPortResult(TypedDict):
    """Color or blink pattern and the current panel mode when printed."""

    current_mode: NotRequired[str]
    state: NotRequired[str]


_PORT = rf"show hardware led port (?P<port>(?!.*\|){INTERFACE_ARGUMENT})"
_MODE = _PORT + r" (?P<mode>[^\s|]+)"


@register(OS.CISCO_IOSXE, _MODE, doc_template="show hardware led port <port> <mode>")
@register(OS.CISCO_IOSXE, _PORT, doc_template="show hardware led port <port>")
class ShowHardwareLedPortParser(
    BaseParser[ShowHardwareLedPortResult, "ShowHardwareLedPortResultWithNulls"]
):
    """Parse LED queries with and without a mode argument."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHardwareLedPortResult:
        """Read the returned state independently of the queried mode."""
        lines = Lines(output, rf"{_PORT}(?: \S+)?")
        mode = lines.value(r"Current Mode:\s+(\S+)")
        state = lines.value(r"(\S+)")
        lines.finish()
        result: ShowHardwareLedPortResult = {}
        if state:
            result["state"] = state
        if mode:
            result["current_mode"] = mode
        if not result:
            raise ValueError("Missing port LED state")
        return result
