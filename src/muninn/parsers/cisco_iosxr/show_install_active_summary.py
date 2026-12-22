"""Parse IOS XR show install active summary."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_install_active_summary import (
        ActiveSummaryWithNulls,
    )

PackageName = Annotated[str, SchemaDoc("Package name.")]


class ActiveSummary(TypedDict):
    """Software release and optional package versions."""

    label: str
    packages: dict[PackageName, str]


@register(OS.CISCO_IOSXR, r"show install active summary")
class ShowInstallActiveSummaryParser(
    BaseParser[ActiveSummary, "ActiveSummaryWithNulls"]
):
    """Read release labels and optional package versions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ActiveSummary:
        """Read release labels and optional package versions."""
        label = re.search(r"(?m)^\s*Label\s*:\s*(\S+)", output)
        header = re.search(r"(?m)^\s*Optional Packages\s+Version\s*$", output)
        if not label or not header:
            raise ValueError("Missing release or optional package header")
        packages: dict[str, str] = {}
        for line in output[header.end() :].splitlines():
            if row := re.fullmatch(r"([\w.][\w.-]*)\s+(\S+)", line.strip()):
                if row[1] in packages:
                    raise ValueError(f"Duplicate package {row[1]}")
                packages[row[1]] = row[2]
        if not packages:
            raise ValueError("No optional packages")
        return {"label": label[1], "packages": packages}
