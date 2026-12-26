"""Parse 'show fips status' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import lines
from ._routing import fields

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_fips_status import ShowFipsStatusResultWithNulls


class ShowFipsStatusResult(TypedDict, total=False):
    """Reported FIPS status and switch mode."""

    fips_status: str
    switch_mode: str


@register(OS.CISCO_NXOS, "show fips status")
class ShowFipsStatusParser(
    BaseParser[ShowFipsStatusResult, "ShowFipsStatusResultWithNulls"]
):
    """Parse the NX-OS FIPS settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFipsStatusResult:
        """Keep the FIPS status separate from the switch mode."""
        result = fields(
            list(lines(output, cls.command)),
            (
                r"FIPS Status:\s*(?P<fips_status>.+)",
                r"Switch Mode:\s*(?P<switch_mode>.+)",
            ),
        )
        if not result:
            raise ValueError("No FIPS status or switch mode")
        return cast(ShowFipsStatusResult, result)
