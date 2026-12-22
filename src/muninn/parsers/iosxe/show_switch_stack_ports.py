"""Parse IOS-XE 'show switch stack-ports' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_switch_stack_ports import (
        ShowSwitchStackPortsResultWithNulls,
    )

StackPortNumber = Annotated[str, SchemaDoc("Stack port number.")]


class StackPort(TypedDict):
    """Status of one stack port."""

    status: NotRequired[str]


class ShowSwitchStackPortsResult(TypedDict):
    """Parsed switch stack-ports data."""

    switches: dict[SwitchNumber, dict[StackPortNumber, StackPort]]


@register(OS.CISCO_IOSXE, "show switch stack-ports")
class ShowSwitchStackPortsParser(
    BaseParser[ShowSwitchStackPortsResult, "ShowSwitchStackPortsResultWithNulls"]
):
    """Parse 'show switch stack-ports'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSwitchStackPortsResult:
        """Extract switch stack-ports data."""
        switches: dict[str, dict[str, StackPort]] = {}
        for line in output.splitlines():
            parts = line.split()
            if not parts or not parts[0].isdecimal():
                continue
            if len(parts) != 3 or parts[0] in switches:
                msg = f"Invalid stack port row: {line}"
                raise ValueError(msg)
            switches[parts[0]] = {
                str(port): StackPort()
                if is_placeholder(status)
                else StackPort(status=status)
                for port, status in enumerate(parts[1:], start=1)
            }
        if not switches:
            msg = "No stack ports found"
            raise ValueError(msg)
        return {"switches": switches}
