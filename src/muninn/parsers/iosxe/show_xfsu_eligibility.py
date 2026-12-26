"""Parse IOS-XE 'show xfsu eligibility' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, is_placeholder, read_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_xfsu_eligibility import (
        ShowXfsuEligibilityResultWithNulls,
    )


CheckName = Annotated[str, SchemaDoc("Eligibility check as labeled in the table.")]


class Check(TypedDict, total=False):
    """Result, reason, and remediation for one check."""

    status: str
    reason: str
    suggested_fixes: list[str]


class ShowXfsuEligibilityResult(TypedDict):
    """Fast upgrade support, eligibility checks, and summary."""

    reload_fast_supported: NotRequired[str]
    xfsu_supported: NotRequired[str]
    platform_status: NotRequired[str]
    stack_configuration: NotRequired[str]
    eligibility_checks: dict[CheckName, Check]
    notes: NotRequired[list[str]]
    xfsu_eligibility: NotRequired[str]
    unsupported_protocols_url: NotRequired[str]


_SETTINGS = {
    "Reload fast supported": "reload_fast_supported",
    "xFSU supported": "xfsu_supported",
    "Reload Fast PLATFORM Status": "platform_status",
    "xFSU PLATFORM Status": "platform_status",
    "Stack Configuration": "stack_configuration",
}


def _check(value: str) -> Check:
    status, _, reason = value.partition(":")
    entry = Check()
    if not is_placeholder(status.strip()):
        entry["status"] = status.strip()
    if not is_placeholder(reason.strip()):
        entry["reason"] = reason.strip()
    return entry


def _checks(lines: Lines, result: ShowXfsuEligibilityResult) -> None:
    header = lines.expect(r"Eligibility Check\s+Status")
    column = header[0].index("Status")
    lines.expect(r"=+\s+=+")
    current = None
    while lines.rows:
        if note := lines.take(r"(?i:note):\s*(.+)"):
            result.setdefault("notes", []).append(note[1])
        elif current is not None and lines.take("Suggested fixes:"):
            fix = lines.expect(r"Suggest .+")
            current.setdefault("suggested_fixes", []).append(fix[0])
        elif row := lines.take(rf"(.{{{column - 1}}}[\s:])\s*(.+)") or lines.take(
            rf"(.{{{column}}})\s*(\S+)"
        ):
            # In both layouts the value starts under Status. Newer labels end in ':'.
            label = row[1].rstrip().removesuffix(":")
            current = _check(row[2].strip())
            add(result["eligibility_checks"], label, current, row[0])
        else:
            break
    if not result["eligibility_checks"]:
        raise ValueError(f"Missing eligibility checks: {lines.next_line}")


@register(OS.CISCO_IOSXE, "show xfsu eligibility")
class ShowXfsuEligibilityParser(
    BaseParser[ShowXfsuEligibilityResult, "ShowXfsuEligibilityResultWithNulls"]
):
    """Parser for 'show xfsu eligibility' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowXfsuEligibilityResult:
        """Handle aligned checks and the newer colon-separated summary."""
        lines = Lines(output, "show xfsu eligibility")
        settings = []
        while lines.rows and lines.next_line.partition(":")[0] in _SETTINGS:
            settings.append(lines.rows.popleft())
        fields = read_fields(settings, _SETTINGS, set(), strict=True)
        result = cast(ShowXfsuEligibilityResult, dict(fields, eligibility_checks={}))
        _checks(lines, result)
        if lines.take("XFSU Eligibility Summary"):
            lines.expect("=+")
            if status := lines.value(r"XFSU Eligibility:\s*(.+)"):
                result["xfsu_eligibility"] = status
            lines.expect("=+")
            if note := lines.take(r"NOTE:\s*(.+)"):
                result.setdefault("notes", []).append(note[1])
        if link := lines.take(
            r"For all the list of protocols un-support,"
            r"please refer the following link (\S+)"
        ):
            result["unsupported_protocols_url"] = link[1]
        lines.finish()
        return result
