"""Parse Check Point Gaia 'show domainname' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_domainname import (
        ShowDomainnameResultWithNulls,
    )


class ShowDomainnameResult(TypedDict):
    """Configured domain name."""

    domain_name: str


@register(OS.CHECKPOINT_GAIA, "show domainname")
class ShowDomainnameParser(
    BaseParser[ShowDomainnameResult, "ShowDomainnameResultWithNulls"]
):
    """Parse 'show domainname'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowDomainnameResult:
        """Parse the output of 'show domainname'."""
        rows = lines(output, cls.command)
        match = (
            re.fullmatch(r"Domain name[ \t]+(\S+)", rows[0].strip())
            if len(rows) == 1
            else None
        )
        if not match or not populated(match[1]):
            raise ValueError(f"Invalid domain name: {output}")
        return {"domain_name": match[1]}
