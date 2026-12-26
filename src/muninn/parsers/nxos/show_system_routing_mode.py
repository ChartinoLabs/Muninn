"""Parse 'show system routing mode' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fabric import read_fields
from ._tables import lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_routing_mode import (
        ShowSystemRoutingModeResultWithNulls,
    )


class ShowSystemRoutingModeResult(TypedDict, total=False):
    """Configured and applied routing modes."""

    configured_system_routing_mode: str
    applied_system_routing_mode: str


_FIELDS = {
    "Configured System Routing Mode": ("configured_system_routing_mode", str),
    "Applied System Routing Mode": ("applied_system_routing_mode", str),
}


@register(OS.CISCO_NXOS, "show system routing mode")
class ShowSystemRoutingModeParser(
    BaseParser[ShowSystemRoutingModeResult, "ShowSystemRoutingModeResultWithNulls"]
):
    """Parse 'show system routing mode' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemRoutingModeResult:
        """Parse the CLI output."""
        data = read_fields(list(lines(output)), _FIELDS)
        if not data:
            raise ValueError("Missing system mode")
        return cast(ShowSystemRoutingModeResult, data)
