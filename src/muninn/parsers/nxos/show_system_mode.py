"""Parse 'show system mode' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fabric import read_fields
from ._tables import lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_mode import ShowSystemModeResultWithNulls


class ShowSystemModeResult(TypedDict):
    """System operating mode."""

    system_mode: str


_FIELDS = {
    "System Mode": ("system_mode", str),
}


@register(OS.CISCO_NXOS, "show system mode")
class ShowSystemModeParser(
    BaseParser[ShowSystemModeResult, "ShowSystemModeResultWithNulls"]
):
    """Parse 'show system mode' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemModeResult:
        """Parse the CLI output."""
        data = read_fields(list(lines(output)), _FIELDS)
        if not data:
            raise ValueError("Missing system mode")
        return cast(ShowSystemModeResult, data)
