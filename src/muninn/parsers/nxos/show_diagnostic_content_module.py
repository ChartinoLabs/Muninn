"""Parse NX-OS 'show diagnostic content module' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc
from muninn.tags import ParserTag

from ._tables import blocks, insert, lines, present, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_diagnostic_content_module import (
        ShowDiagnosticContentModuleResultWithNulls,
    )


TestId = Annotated[str, SchemaDoc("Diagnostic test ID.")]


class DiagnosticTest(TypedDict):
    """Attributes and scheduled testing interval for a diagnostic."""

    name: str
    attributes: str
    testing_interval: NotRequired[str]


class ModuleContent(TypedDict):
    """Diagnostic suite on a module."""

    description: str
    tests: dict[TestId, DiagnosticTest]


class ShowDiagnosticContentModuleResult(TypedDict):
    """Module diagnostic test catalogs."""

    modules: dict[ModuleNumber, ModuleContent]


def _rows(output: str) -> Iterator[str]:
    for line in lines(output):
        if line in {
            "Diagnostics test suite attributes:",
            "Testing Interval",
            "ID Name Attributes (hh:mm:ss)",
        } or re.fullmatch(r"[A-Z/*]+ - .+ / NA|[_ ]+", line):
            continue
        yield line


@register(
    OS.CISCO_NXOS,
    r"show diagnostic content module (?P<module>\d+)",
    doc_template="show diagnostic content module <module>",
)
class ShowDiagnosticContentModuleParser(
    BaseParser[
        ShowDiagnosticContentModuleResult, "ShowDiagnosticContentModuleResultWithNulls"
    ]
):
    """Parse show diagnostic content module on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowDiagnosticContentModuleResult:
        """Parse the CLI output."""
        modules: dict[str, ModuleContent] = {}
        for header, rows in blocks(_rows(output), r"Module (\d+): (.+)"):
            module = insert(
                modules, header[1], ModuleContent(description=header[2], tests={})
            )
            pattern = r"(\d+)\) ([^>)]+?) *-+> (\S+)(?: (\S+))?"
            for row in wrapped(rows, pattern):
                match = re.fullmatch(pattern, row)
                if not match:
                    raise ValueError(f"Invalid diagnostic test: {row}")
                entry = DiagnosticTest(name=match[2], attributes=match[3])
                if match[4] != "-NA-" and present(match[4]):
                    entry["testing_interval"] = match[4]
                insert(module["tests"], match[1], entry)
        return {"modules": modules}
