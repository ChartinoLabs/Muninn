"""Parse NX-OS 'show diagnostic result module <module> test <test> detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc
from muninn.tags import ParserTag

from ._fields import add_field
from ._tables import blocks, insert, lines, present
from .show_diagnostic_content_module import TestId

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_diagnostic_result_module_test_detail import (
        ShowDiagnosticResultModuleTestDetailResultWithNulls,
    )


PortNumber = Annotated[str, SchemaDoc("Port number on the module.")]


class TestDetails(TypedDict, total=False):
    """Diagnostic history and scheduling information."""

    error_code: str
    total_run_count: int
    last_test_execution_time: str
    first_test_failure_time: str
    last_test_failure_time: str
    last_test_pass_time: str
    total_failure_count: int
    consecutive_failure_count: int
    last_failure_reason: str
    next_execution_time: str


class TestResult(TestDetails):
    """Test outcome and per-port result codes."""

    name: str
    result: NotRequired[str]
    ports: NotRequired[dict[PortNumber, str]]


class ModuleResult(TypedDict):
    """Module bootup level and tests."""

    description: str
    diagnostic_level_at_card_bootup: NotRequired[str]
    tests: dict[TestId, TestResult]


class ShowDiagnosticResultModuleTestDetailResult(TypedDict):
    """Bootup diagnostic policy and results by module."""

    current_bootup_diagnostic_level: NotRequired[str]
    modules: dict[ModuleNumber, ModuleResult]


_LEGEND = {
    "Test results: (. = Pass, F = Fail, I = Incomplete,",
    "U = Untested, A = Abort, E = Error disabled)",
}


def _test(header: re.Match[str], rows: list[str]) -> TestResult:
    result = TestResult(name=header[2])
    if present(header[3]):
        result["result"] = header[3]
    body = iter(rows)
    for row in body:
        if re.fullmatch(r"Port(?: \d+)+", row):
            values = next(body, "")
            ports = row.split()[1:]
            if len(ports) != len(values.split()):
                raise ValueError(f"Misaligned diagnostic results: {row} / {values}")
            for port, code in zip(ports, values.split(), strict=True):
                if present(code):
                    insert(result.setdefault("ports", {}), port, code)
        elif match := re.fullmatch(r"(.+?) -+> *(.*)", row):
            field = match[1].lower().replace(" ", "_")
            add_field(
                cast(dict[str, object], result), TestDetails, field, match[2], row
            )
        else:
            raise ValueError(f"Invalid diagnostic result: {row}")
    return result


def _module(description: str, rows: list[str]) -> ModuleResult:
    module = ModuleResult(description=description, tests={})
    if rows and (
        level := re.fullmatch(r"Diagnostic level at card bootup: (.+)", rows[0])
    ):
        rows.pop(0)
        if present(level[1]):
            module["diagnostic_level_at_card_bootup"] = level[1]
    for header, body in blocks(rows, r"(\d+)\) (.+): (.+)"):
        insert(module["tests"], header[1], _test(header, body))
    return module


@register(
    OS.CISCO_NXOS,
    r"show diagnostic result module (?P<module>\d+) test (?P<test>\d+) detail",
    doc_template="show diagnostic result module <module> test <test> detail",
)
class ShowDiagnosticResultModuleTestDetailParser(
    BaseParser[
        ShowDiagnosticResultModuleTestDetailResult,
        "ShowDiagnosticResultModuleTestDetailResultWithNulls",
    ]
):
    """Parse show diagnostic result module <module> test <test> detail on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowDiagnosticResultModuleTestDetailResult:
        """Parse the CLI output."""
        rows = [
            row
            for row in lines(output)
            if row not in _LEGEND and not re.fullmatch(r"-+|_+", row)
        ]
        result = ShowDiagnosticResultModuleTestDetailResult(modules={})
        if rows and (
            level := re.fullmatch(r"Current bootup diagnostic level: (.+)", rows[0])
        ):
            rows.pop(0)
            if present(level[1]):
                result["current_bootup_diagnostic_level"] = level[1]
        for header, body in blocks(rows, r"Module (\d+): (.+)"):
            insert(result["modules"], header[1], _module(header[2], body))
        return result
