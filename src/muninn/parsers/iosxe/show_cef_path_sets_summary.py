"""Parse IOS-XE CEF path set counts."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._mpls import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cef_path_sets_summary import (
        ShowCefPathSetsSummaryResultWithNulls,
    )


PathSetId = Annotated[str, SchemaDoc("Hexadecimal CEF path set ID.")]


class PathSet(TypedDict):
    """A reported set can lack a numeric path count."""

    num_paths: NotRequired[int]


class ShowCefPathSetsSummaryResult(TypedDict):
    """Number of paths by path set ID."""

    path_sets: dict[PathSetId, PathSet]


@register(OS.CISCO_IOSXE, "show cef path sets summary")
class ShowCefPathSetsSummaryParser(
    BaseParser[ShowCefPathSetsSummaryResult, "ShowCefPathSetsSummaryResultWithNulls"]
):
    """Parse IOS-XE CEF path set counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowCefPathSetsSummaryResult:
        """Read each path set and its path count."""
        sets: dict[str, PathSet] = {}
        for line in command_body(output, cls.command).splitlines():
            if not line.strip():
                continue
            row = re.fullmatch(
                rf"Path Set Id (0x[\da-fA-F]+)\s+Num Paths {NUMBER}", line.strip()
            )
            if not row or row[1] in sets:
                raise ValueError(f"Invalid or duplicate path set: {line}")
            sets[row[1]] = {"num_paths": int(row[2])} if row[2] else {}
        if not sets:
            raise ValueError("No CEF path sets")
        return {"path_sets": sets}
