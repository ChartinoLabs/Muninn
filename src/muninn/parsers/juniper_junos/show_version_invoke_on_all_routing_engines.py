"""Parser for 'show version invoke-on all-routing-engines' on Juniper Junos."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._chassis import blocks, lines
from .show_version import ShowVersionParser, ShowVersionResult

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_version_invoke_on_all_routing_engines import (
        ShowVersionInvokeOnAllRoutingEnginesResultWithNulls,
    )


EngineName = Annotated[str, SchemaDoc("Routing engine name, such as re0.")]


class ShowVersionInvokeOnAllRoutingEnginesResult(TypedDict):
    """Version information by routing engine."""

    routing_engines: dict[EngineName, ShowVersionResult]


@register(OS.JUNIPER_JUNOS, "show version invoke-on all-routing-engines")
class ShowVersionInvokeOnAllRoutingEnginesParser(
    BaseParser[
        ShowVersionInvokeOnAllRoutingEnginesResult,
        "ShowVersionInvokeOnAllRoutingEnginesResultWithNulls",
    ]
):
    """Parse 'show version invoke-on all-routing-engines' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVersionInvokeOnAllRoutingEnginesResult:
        """Parse the CLI output."""
        rows = lines(
            output, r"show version invoke-on all-routing-engines(?: \| no-more)?"
        )
        sections = blocks(rows, r"(re\d+):")
        return {
            "routing_engines": {
                name: ShowVersionParser.parse_version_lines(body)
                for name, body in sections.items()
            }
        }
