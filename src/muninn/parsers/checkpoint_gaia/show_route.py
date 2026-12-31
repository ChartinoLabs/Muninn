"""Parse Check Point Gaia 'show route' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.checkpoint_gaia._gaia_fields import lines
from muninn.parsers.checkpoint_gaia._gaia_routes import Routes, parse_routes
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_route import ShowRouteResultWithNulls


class ShowRouteResult(TypedDict):
    """IPv4 routes by prefix, code, and interface."""

    routes: Routes


@register(OS.CHECKPOINT_GAIA, "show route")
class ShowRouteParser(BaseParser[ShowRouteResult, "ShowRouteResultWithNulls"]):
    """Parse 'show route'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRouteResult:
        """Parse the output of 'show route'."""
        return {"routes": parse_routes(lines(output, cls.command), 4)}
