"""IOS-XE diagnostic results for switch and module tests."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value, is_placeholder
from muninn.parsers.iosxe._security import Lines, report_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_diagnostic_result_switch_test_detail import (
        ShowDiagnosticResultSwitchTestDetailResultWithNulls,
    )

TestId = Annotated[str, SchemaDoc("Diagnostic test ID.")]
PortNumber = Annotated[str, SchemaDoc("Port number under the diagnostic test.")]
ResultCode = Annotated[str, SchemaDoc("Diagnostic result symbol.")]


class TestDetails(TypedDict, total=False):
    """Execution history and error information."""

    error_code: int
    error_name: str
    total_run_count: int
    last_test_testing_type: str
    last_test_execution_time: str
    first_test_failure_time: str
    last_test_failure_time: str
    last_test_pass_time: str
    total_failure_count: int
    consecutive_failure_count: int


class TestResult(TestDetails):
    """Test name and overall or per-port result symbols."""

    name: str
    result: NotRequired[str]
    ports: NotRequired[dict[PortNumber, str]]


class ShowDiagnosticResultSwitchTestDetailResult(TypedDict):
    """Bootup policy, result legend, and diagnostic tests by ID."""

    current_bootup_diagnostic_level: NotRequired[str]
    legend: dict[ResultCode, str]
    tests: dict[TestId, TestResult]


_COUNTS = {
    "Total run count": "total_run_count",
    "Total failure count": "total_failure_count",
    "Consecutive failure count": "consecutive_failure_count",
}
_TEXT = {
    "Last test testing type": "last_test_testing_type",
    "Last test execution time": "last_test_execution_time",
    "First test failure time": "first_test_failure_time",
    "Last test failure time": "last_test_failure_time",
    "Last test pass time": "last_test_pass_time",
}


_LABELS = _TEXT.keys() | _COUNTS.keys() | {"Error code"}


def _legend(lines: Lines) -> dict[str, str]:
    row = lines.expect(r"\s*Test results:\s*\((.+)\)")
    legend: dict[str, str] = {}
    for item in row[1].split(","):
        match = re.fullmatch(r"\s*(\S+)\s*=\s*(.+)", item)
        if not match:
            raise ValueError(f"Invalid result legend: {row[0]}")
        add(legend, match[1], match[2], row[0])
    return legend


def _port_codes(header: str, row: str) -> list[str]:
    # The symbols line up with the last digit of each port number.
    columns = [m.end() - 1 for m in re.finditer(r"\d+", header)]
    codes = row.split()
    if len(codes) == len(columns):
        return codes
    sparse = {m.start(): m[0] for m in re.finditer(r"\S+", row)}
    if sparse.keys() - set(columns):
        raise ValueError(f"Misaligned port results: {header} / {row}")
    return [sparse.get(column, "") for column in columns]


def _ports(lines: Lines) -> dict[str, str]:
    ports: dict[str, str] = {}
    seen: set[str] = set()
    while header := lines.take(r"\s*Port(?:\s+\d+)+"):
        numbers = header[0].split()[1:]
        lines.expect(r"\s*-+")
        codes = _port_codes(header[0], lines.expect(".+")[0])
        for port, code in zip(numbers, codes, strict=True):
            if port in seen:
                raise ValueError(f"Duplicate diagnostic port: {header[0]}")
            seen.add(port)
            if not is_placeholder(code):
                ports[port] = code
    return ports


def _error(data: dict[str, str | int], value: str, row: str) -> None:
    error = re.fullmatch(r"(.*?)\s*\(([^()]*)\)", value)
    if not error:
        raise ValueError(f"Invalid error code: {row}")
    if (code := counter_value(error[1], row)) is not None:
        data["error_code"] = code
    if not is_placeholder(error[2]):
        data["error_name"] = error[2]


def _details(lines: Lines) -> TestDetails:
    data: dict[str, str | int] = {}
    seen: set[str] = set()
    while row := lines.take(r"\s*([^\d\s].*?)\s+-+>\s*(.*)"):
        label, value = row.groups()
        if label in seen or label not in _LABELS:
            raise ValueError(f"Unexpected diagnostic field: {row[0]}")
        seen.add(label)
        if is_placeholder(value):
            continue
        if label in _TEXT:
            data[_TEXT[label]] = value
        elif label in _COUNTS:
            if not value.isdecimal():
                raise ValueError(f"Invalid diagnostic count: {row[0]}")
            data[_COUNTS[label]] = int(value)
        else:
            _error(data, value, row[0])
    return cast(TestDetails, data)


def _test(lines: Lines, header: re.Match[str]) -> TestResult:
    test = TestResult(name=header[2])
    if header[3] is None:
        if ports := _ports(lines):
            test["ports"] = ports
    elif not is_placeholder(header[3]):
        test["result"] = header[3]
    test.update(**_details(lines))
    if len(test) == 1:
        raise ValueError(f"Missing test data for {header[0]}: {lines.next_line}")
    return test


@register(
    OS.CISCO_IOSXE,
    r"show diagnostic result module (?P<module>\d+) "
    r"test (?P<test>\d+(?:-\d+)?|Test[\w-]+) detail",
    doc_template="show diagnostic result module <module> test <test> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show diagnostic result switch (?P<switch>\d+) module (?P<module>\d+) "
    r"test (?P<test>[^\s|]+) detail",
    doc_template=(
        "show diagnostic result switch <switch> module <module> test <test> detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show diagnostic result switch (?P<switch>\d+) test (?P<test>[^\s|]+) detail",
    doc_template="show diagnostic result switch <switch> test <test> detail",
)
class ShowDiagnosticResultSwitchTestDetailParser(
    BaseParser[
        ShowDiagnosticResultSwitchTestDetailResult,
        "ShowDiagnosticResultSwitchTestDetailResultWithNulls",
    ]
):
    """Parse detailed switch or module test results."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowDiagnosticResultSwitchTestDetailResult:
        """Read each test once, joining successive port tables by port number."""
        rows = report_rows(
            output,
            r"show\s+diagnostic\s+result\s+"
            r"(?:switch\s+\d+(?:\s+module\s+\d+)?|module\s+\d+)"
            r"\s+test\s+\S+\s+detail",
        )
        lines = Lines.from_rows([row.expandtabs().rstrip() for row in rows])
        level = lines.value(r"\s*Current bootup diagnostic level:\s*(.*)")
        result = ShowDiagnosticResultSwitchTestDetailResult(
            legend=_legend(lines), tests={}
        )
        if level:
            result["current_bootup_diagnostic_level"] = level
        lines.expect(r"\s*_+")
        while lines.rows:
            header = lines.expect(r"\s*(\d+)\)\s+(\S+?)(?::|\s*-+>\s*(.*))")
            add(result["tests"], header[1], _test(lines, header), header[0])
            lines.take(r"\s*_+")
        if not result["tests"]:
            raise ValueError("Missing diagnostic tests")
        return result
