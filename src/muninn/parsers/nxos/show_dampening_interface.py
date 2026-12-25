"""Parse NX-OS 'show dampening interface' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._tables import NUMBER, fields, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_dampening_interface import (
        ShowDampeningInterfaceResultWithNulls,
    )


class ShowDampeningInterfaceResult(TypedDict, total=False):
    """Counts of interfaces with dampening configured and in suppressed state."""

    configured_interfaces: int
    suppressed_interfaces: int


_COUNTS = (
    r"number of interfaces configured with dampening = "
    rf"(?P<configured_interfaces>{NUMBER})",
    rf"number of interfaces in suppressed state = (?P<suppressed_interfaces>{NUMBER})",
)


@register(OS.CISCO_NXOS, "show dampening interface")
class ShowDampeningInterfaceParser(
    BaseParser[ShowDampeningInterfaceResult, "ShowDampeningInterfaceResultWithNulls"]
):
    """Parse show dampening interface on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowDampeningInterfaceResult:
        """Parse the CLI output."""
        result = ShowDampeningInterfaceResult()
        for line in lines(output):
            if not fields(
                line,
                _COUNTS,
                result,
                {"configured_interfaces", "suppressed_interfaces"},
            ):
                raise ValueError(f"Invalid interface count: {line}")
        return result
