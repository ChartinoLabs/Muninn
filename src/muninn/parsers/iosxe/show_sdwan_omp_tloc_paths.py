"""Parser for 'show sdwan omp tloc-paths' on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._sdwan import Color, TlocAddress, read_row, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_omp_tloc_paths import (
        ShowSdwanOmpTlocPathsResultWithNulls,
    )


class ShowSdwanOmpTlocPathsResult(TypedDict):
    """Encapsulations by TLOC address and transport color."""

    tloc_paths: dict[TlocAddress, dict[Color, list[str]]]


@register(OS.CISCO_VIPTELA, "show omp tloc-paths")
@register(OS.CISCO_IOSXE, "show sdwan omp tloc-paths")
class ShowSdwanOmpTlocPathsParser(
    BaseParser[ShowSdwanOmpTlocPathsResult, "ShowSdwanOmpTlocPathsResultWithNulls"]
):
    """Read omp tloc-paths output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanOmpTlocPathsResult:
        """Parse omp tloc-paths records."""
        rows = read_rows(output, r"(?:sdwan )?omp tloc-paths")
        result = ShowSdwanOmpTlocPathsResult(tloc_paths={})
        while rows:
            row = read_row(
                rows, rf"tloc-paths entries\s+({IPV4_ADDRESS})\s+(\S+)\s+(\S+)"
            )
            address, color, encap = row.groups()
            paths = result["tloc_paths"].setdefault(address, {}).setdefault(color, [])
            if encap in paths:
                raise ValueError(f"Duplicate TLOC path: {row[0]}")
            paths.append(encap)
        if not result["tloc_paths"]:
            raise ValueError("No TLOC paths found")
        return result
