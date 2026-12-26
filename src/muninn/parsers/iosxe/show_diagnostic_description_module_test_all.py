"""IOS-XE module diagnostic test descriptions."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines, named_blocks
from muninn.parsers.iosxe.show_diagnostic_status import TestName
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_diagnostic_description_module_test_all import (
        ShowDiagnosticDescriptionModuleTestAllResultWithNulls,
    )


class ShowDiagnosticDescriptionModuleTestAllResult(TypedDict):
    """Descriptions by diagnostic test name."""

    tests: dict[TestName, str]


@register(
    OS.CISCO_IOSXE,
    r"show diagnostic description module (?P<module>[^\s|]+) test all",
    doc_template="show diagnostic description module <module> test all",
)
class ShowDiagnosticDescriptionModuleTestAllParser(
    BaseParser[
        ShowDiagnosticDescriptionModuleTestAllResult,
        "ShowDiagnosticDescriptionModuleTestAllResultWithNulls",
    ]
):
    """Parse module test descriptions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowDiagnosticDescriptionModuleTestAllResult:
        """Join the indented lines under each test heading."""
        sections = named_blocks(
            cli_lines(output, aligned=True), re.compile(r"(\S+)\s*:"), keep_spacing=True
        )
        tests = {}
        for name, rows in sections.items():
            if not rows:
                raise ValueError(f"Missing description for {name}")
            for row in rows:
                if not row[0].isspace():
                    raise ValueError(f"Unexpected diagnostic description: {row}")
            tests[name] = " ".join(row.strip() for row in rows)
        return {"tests": tests}
