"""Parse Check Point Gaia 'show version all' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_version_all import (
        ShowVersionAllResultWithNulls,
    )


class ShowVersionAllResult(TypedDict, total=False):
    """Gaia product and OS version details."""

    product_version: str
    os_build: str
    os_kernel_version: str
    os_edition: str


_FIELD = re.compile(r"(Product version|OS build|OS kernel version|OS edition)\s+(.+)")


@register(OS.CHECKPOINT_GAIA, "show version")
@register(OS.CHECKPOINT_GAIA, "show version all")
class ShowVersionAllParser(
    BaseParser[ShowVersionAllResult, "ShowVersionAllResultWithNulls"]
):
    """Parse 'show version all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVersionAllResult:
        """Parse the output of 'show version all'."""
        result: dict[str, str] = {}
        seen: set[str] = set()
        for line in lines(output, "show version all", alias="show version"):
            match = _FIELD.fullmatch(line.strip())
            if not match or match[1] in seen:
                raise ValueError(f"Invalid or duplicate version field: {line}")
            seen.add(match[1])
            if populated(match[2]):
                result[match[1].lower().replace(" ", "_")] = match[2]
        if not result:
            raise ValueError("Missing version details")
        return cast(ShowVersionAllResult, result)
