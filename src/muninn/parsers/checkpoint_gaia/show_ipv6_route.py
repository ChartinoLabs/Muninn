"""Parse Check Point Gaia 'show ipv6 route' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.checkpoint_gaia._gaia_fields import lines
from muninn.parsers.checkpoint_gaia._gaia_routes import Routes, parse_routes
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_ipv6_route import (
        ShowIpv6RouteResultWithNulls,
    )


class ShowIpv6RouteResult(TypedDict):
    """IPv6 routes by prefix, code, and interface."""

    routes: Routes


@register(OS.CHECKPOINT_GAIA, "show ipv6 route")
class ShowIpv6RouteParser(
    BaseParser[ShowIpv6RouteResult, "ShowIpv6RouteResultWithNulls"]
):
    """Parse 'show ipv6 route'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6RouteResult:
        """Parse the output of 'show ipv6 route'."""
        return {"routes": parse_routes(lines(output, cls.command), 6)}
