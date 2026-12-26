"""Parse 'show nxsecure packages' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nxsecure_packages import (
        ShowNxsecurePackagesResultWithNulls,
    )


class ShowNxsecurePackagesResult(TypedDict):
    """NX-Secure packages in display order."""

    packages: list[str]


@register(OS.CISCO_NXOS, "show nxsecure packages")
class ShowNxsecurePackagesParser(
    BaseParser[ShowNxsecurePackagesResult, "ShowNxsecurePackagesResultWithNulls"]
):
    """Parse 'show nxsecure packages' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowNxsecurePackagesResult:
        """Parse 'show nxsecure packages' output."""
        rows = list(lines(output, "show nxsecure packages"))
        if not rows or rows.pop(0) != "Package List:":
            raise ValueError("Missing package list heading")
        if not rows:
            raise ValueError("Missing NX-Secure packages")
        for row in rows:
            if not re.fullmatch(r"[\w.-]+\.\w+", row):
                raise ValueError(f"Invalid package name: {row}")
        return {"packages": rows}
