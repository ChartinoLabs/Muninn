"""Parse acm merge <configlet> on IOS-XE."""

import re
from textwrap import dedent
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, report_rows
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.acm_merge import AcmMergeResultWithNulls


class Stage(TypedDict):
    """Result of one operation stage."""

    status: str
    time_msec: NotRequired[int]
    failed_command: NotRequired[str]
    failed_reason: NotRequired[str]


class AcmMergeResult(TypedDict):
    """ACM merge, replace, rollback, or validation report."""

    operation: str
    configlet: NotRequired[str]
    target: NotRequired[str]
    validation: NotRequired[Stage]
    apply: NotRequired[Stage]
    net_diff: NotRequired[str]
    status: NotRequired[str]
    message: NotRequired[str]
    log_messages: NotRequired[list[str]]


def _stage(lines: Lines) -> Stage:
    stage = Stage(status=lines.expect(r"\s*Status\s*:\s*(.+)")[1])
    if (duration := lines.number(r"\s*Time\s*:\s*(.+?)(?: msec)?")) is not None:
        stage["time_msec"] = duration
    if lines.take(r"\s*Failed [Cc]ommand:"):
        stage["failed_command"] = lines.expect(".+")[0].strip()
    if lines.take(r"\s*Failed [Rr]eason:"):
        command = lines.expect(".+")[0]
        marker = lines.expect(r"\s*\^")[0]
        reason = lines.expect(r"\s*% .+")[0]
        stage["failed_reason"] = dedent("\n".join([command, marker, reason]))
    return stage


@register(
    OS.CISCO_IOSXE, r"acm rollback (?P<id>[^\s|]+)", doc_template="acm rollback <id>"
)
@register(
    OS.CISCO_IOSXE,
    r"acm replace (?P<source>[^\s|]+) validate",
    doc_template="acm replace <source> validate",
)
@register(
    OS.CISCO_IOSXE,
    r"acm merge (?P<configlet>[^\s|]+) validate",
    doc_template="acm merge <configlet> validate",
)
@register(
    OS.CISCO_IOSXE,
    r"acm replace (?P<source>[^\s|]+)",
    doc_template="acm replace <source>",
)
@register(
    OS.CISCO_IOSXE,
    r"acm merge (?P<configlet>[^\s|]+)",
    doc_template="acm merge <configlet>",
)
class AcmMergeParser(BaseParser[AcmMergeResult, "AcmMergeResultWithNulls"]):
    """Parse acm merge <configlet> on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> AcmMergeResult:
        """Read the ACM operation and any validation and apply stages."""
        rows = report_rows(output, r"acm (?:merge|replace|rollback) \S+(?: validate)?")
        lines = Lines.from_rows([line.rstrip() for line in rows])
        header = lines.expect(r"\s*Config (\S+) (of Configlet|to Target)\s*:\s*(.+)")
        result = AcmMergeResult(operation=header[1])
        if header[2] == "of Configlet":
            result["configlet"] = header[3]
        else:
            result["target"] = header[3]
        while log := lines.take(r"\*\w+\s+\d+ [\d:.]+ %.+"):
            result.setdefault("log_messages", []).append(log[0])
        if message := lines.take(
            r"\s*(Config diff empty\. No Diff to Validate/Apply|Error: .+)"
        ):
            result["message"] = message[1]
        else:
            lines.expect(r"\s*Validation Stage")
            result["validation"] = _stage(lines)
            if lines.take(r"\s*Apply Stage"):
                result["apply"] = _stage(lines)
            if path := lines.value(r"\s*Config Net-Diff:\s*(.+)"):
                result["net_diff"] = path
            if status := lines.value(
                rf"\s*Config {re.escape(header[1])} Status:\s*(.+)"
            ):
                result["status"] = status
        lines.finish()
        return result
