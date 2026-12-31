"""Parse OneAccess OneOS 'cat bsa bsaboot.inf' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import lines, require
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.cat_bsa_bsaboot_inf import (
        CatBsaBsabootInfResultWithNulls,
    )


class CatBsaBsabootInfResult(TypedDict):
    """Boot binary and configuration paths."""

    binary: str
    configuration: str


@register(OS.ONEACCESS_ONEOS, "cat bsa bsaboot.inf")
class CatBsaBsabootInfParser(
    BaseParser[CatBsaBsabootInfResult, "CatBsaBsabootInfResultWithNulls"]
):
    """Parse 'cat bsa bsaboot.inf'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> CatBsaBsabootInfResult:
        """Read boot binary and configuration paths."""
        rows = lines(output, cls.command)
        if len(rows) != 2:
            raise ValueError(f"Invalid boot paths: {rows}")
        return CatBsaBsabootInfResult(
            binary=require(r"\S+:/\S+", rows[0])[0],
            configuration=require(r"\S+:/\S+", rows[1])[0],
        )
