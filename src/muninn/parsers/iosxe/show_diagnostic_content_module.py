"""Parse IOS-XE 'show diagnostic content module' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, has_value
from muninn.parsers.iosxe.show_diagnostic_result_switch_test_detail import TestId
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_diagnostic_content_module import (
        ShowDiagnosticContentModuleResultWithNulls,
    )


AttributeCodes = Annotated[str, SchemaDoc("Codes for one test attribute position.")]


class DiagnosticTest(TypedDict):
    """One test with its day and clock interval as printed."""

    name: NotRequired[str]
    attributes: NotRequired[str]
    test_interval: NotRequired[str]
    threshold: NotRequired[int]


class ModuleContent(TypedDict):
    """Test suite attribute legend and diagnostic catalog."""

    legend: NotRequired[dict[AttributeCodes, str]]
    tests: dict[TestId, DiagnosticTest]


class ShowDiagnosticContentModuleResult(TypedDict):
    """Diagnostic test suites by module."""

    modules: dict[ModuleNumber, ModuleContent]


def _legend(lines: Lines) -> dict[str, str]:
    legend: dict[str, str] = {}
    while item := lines.take(r"([A-Z*/]+)\s+-\s+(.+)"):
        add(legend, item[1], item[2], item[0])
    if not legend:
        raise ValueError(f"Expected diagnostic attribute: {lines.next_line}")
    return legend


def _test_row(lines: Lines) -> tuple[str, DiagnosticTest, str]:
    # A full test name can reach the arrow or push it onto the next line.
    if name := lines.take(r"\d+\)\s+[^>]+"):
        if not (tail := lines.take(r"-*>.*")):
            raise ValueError(f"Missing diagnostic columns: {name[0]}")
        lines.rows.appendleft(f"{name[0]} {tail[0]}")
    row = lines.expect(
        r"(\d+)\)\s+([^>]+?)\s*-*>"
        rf"(?:\s({PLACEHOLDER}|\S+))?"
        rf"(?:\s+(?:(\d+\s+\d+:\d+:\d+\.\d+)|not configured|{PLACEHOLDER}))?"
        rf"(?:\s+{NUMBER})?"
    )
    test = DiagnosticTest()
    if has_value(row[2]):
        test["name"] = row[2]
    if row[3] and has_value(row[3]):
        test["attributes"] = row[3]
    if row[4]:
        test["test_interval"] = row[4]
    if row[5]:
        test["threshold"] = int(row[5])
    return row[1], test, row[0]


def _module(lines: Lines) -> ModuleContent:
    module = ModuleContent(tests={})
    if lines.take("Diagnostics test suite attributes:"):
        module["legend"] = _legend(lines)

    lines.expect(r"Test Interval\s+Thre-")
    lines.expect(r"ID\s+Test Name\s+Attributes\s+day hh:mm:ss\.ms\s+shold")
    lines.expect(r"=+(?:\s+=+){4}")
    while lines.rows and not lines.next_line.startswith("module "):
        key, test, row = _test_row(lines)
        add(module["tests"], key, test, row)
    if not module["tests"]:
        raise ValueError(f"Expected diagnostic test: {lines.next_line}")
    return module


@register(
    OS.CISCO_IOSXE,
    r"show diagnostic content module (?P<module>\d+)",
    doc_template="show diagnostic content module <module>",
)
@register(OS.CISCO_IOSXE, "show diagnostic content module")
class ShowDiagnosticContentModuleParser(
    BaseParser[
        ShowDiagnosticContentModuleResult, "ShowDiagnosticContentModuleResultWithNulls"
    ]
):
    """Read one or more module test tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowDiagnosticContentModuleResult:
        """Scope each test ID to its module."""
        lines = Lines.from_rows(cli_lines(output))
        modules: dict[str, ModuleContent] = {}
        while lines.rows:
            header = lines.expect(r"module (\d+):")
            add(modules, header[1], _module(lines), header[0])
        if not modules:
            raise ValueError("Missing diagnostic modules")
        return {"modules": modules}
