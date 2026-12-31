"""Parse Check Point Gaia 'show virtual-system all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import insert, lines, table
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_virtual_system_all import (
        ShowVirtualSystemAllResultWithNulls,
    )


VirtualSystemId = Annotated[str, SchemaDoc("Virtual system ID.")]


class ShowVirtualSystemAllResult(TypedDict):
    """Virtual system names by VS ID."""

    virtual_systems: dict[VirtualSystemId, str]


@register(OS.CHECKPOINT_GAIA, "show virtual-system all")
class ShowVirtualSystemAllParser(
    BaseParser[ShowVirtualSystemAllResult, "ShowVirtualSystemAllResultWithNulls"]
):
    """Parse 'show virtual-system all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVirtualSystemAllResult:
        """Parse the output of 'show virtual-system all'."""
        rows = lines(output, cls.command)
        systems: dict[str, str] = {}
        for row in table(rows, "VS ID VS NAME", title="Virtual systems list"):
            match = re.fullmatch(r"(\d+)\s+(\S+)", row.strip())
            if not match or not populated(match[2]):
                raise ValueError(f"Invalid virtual system: {row}")
            insert(systems, match[1], match[2], row)
        return {"virtual_systems": systems}
