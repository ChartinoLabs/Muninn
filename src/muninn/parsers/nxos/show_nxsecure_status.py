"""Parse 'show nxsecure status' on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import lines
from muninn.parsers.nxos._routing import fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nxsecure_status import ShowNxsecureStatusResultWithNulls


class ShowNxsecureStatusResult(TypedDict):
    """Tetragon agent status."""

    tetragon_agent_status: NotRequired[str]


@register(OS.CISCO_NXOS, "show nxsecure status")
class ShowNxsecureStatusParser(
    BaseParser[ShowNxsecureStatusResult, "ShowNxsecureStatusResultWithNulls"]
):
    """Parse 'show nxsecure status' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowNxsecureStatusResult:
        """Parse 'show nxsecure status' output."""
        rows = list(lines(output, "show nxsecure status"))
        if not rows:
            raise ValueError("Missing Tetragon agent status")
        return cast(
            ShowNxsecureStatusResult,
            fields(rows, (r"Tetragon Agent Status:\s*(?P<tetragon_agent_status>.+)",)),
        )
