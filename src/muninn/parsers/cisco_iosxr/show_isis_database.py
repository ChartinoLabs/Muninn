"""Parse Cisco IOS-XR `show isis database`."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr import show_isis_database_detail as detail
from muninn.parsers.cisco_iosxr.show_isis_database_detail import (
    DatabaseLevel,
    InstanceKey,
    IsisLspHeader,
    LspOrigin,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_database import (
        ShowIsisDatabaseResultWithNulls,
    )

FragmentId = Annotated[str, SchemaDoc("LSP fragment ID including leading zeros.")]


class ShowIsisDatabaseResult(TypedDict):
    """Full LSP headers by instance, level, origin and fragment."""

    instances: dict[
        InstanceKey,
        dict[DatabaseLevel, dict[LspOrigin, dict[FragmentId, IsisLspHeader]]],
    ]


@register(OS.CISCO_IOSXR, "show isis database")
class ShowIsisDatabaseParser(
    BaseParser[ShowIsisDatabaseResult, "ShowIsisDatabaseResultWithNulls"]
):
    """Read show isis database on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ISIS})

    @classmethod
    def parse(cls, output: str) -> ShowIsisDatabaseResult:
        """Extract IS-IS database data from the command output."""
        database = detail.ShowIsisDatabaseDetailParser.parse(output)
        instances: dict[str, dict[str, dict[str, dict[str, IsisLspHeader]]]] = {}
        for instance, levels in database["instances"].items():
            for level, lsps in levels.items():
                origins = instances.setdefault(instance, {}).setdefault(level, {})
                for lsp_id, entry in lsps.items():
                    origin, fragment = lsp_id.rsplit("-", 1)
                    origins.setdefault(origin, {})[fragment] = entry
        return {"instances": instances}
