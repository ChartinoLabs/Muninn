"""Parse 'show nxsecure logfiles' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nxsecure_logfiles import (
        ShowNxsecureLogfilesResultWithNulls,
    )


class ShowNxsecureLogfilesResult(TypedDict):
    """NX-Secure log files in display order."""

    logfiles: list[str]


@register(OS.CISCO_NXOS, "show nxsecure logfiles")
class ShowNxsecureLogfilesParser(
    BaseParser[ShowNxsecureLogfilesResult, "ShowNxsecureLogfilesResultWithNulls"]
):
    """Parse 'show nxsecure logfiles' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.LOGGING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowNxsecureLogfilesResult:
        """Parse 'show nxsecure logfiles' output."""
        rows = list(lines(output, "show nxsecure logfiles"))

        if not rows:
            raise ValueError("Missing NX-Secure logfiles")
        for row in rows:
            if not re.fullmatch(r"[\w.-]+\.\w+", row):
                raise ValueError(f"Invalid log file name: {row}")
        return {"logfiles": rows}
