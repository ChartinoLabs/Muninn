"""Parse IOS-XE show aaa common-criteria policy name output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import counter_fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_aaa_common_criteria_policy_name import (
        ShowAaaCommonCriteriaPolicyNameResultWithNulls,
    )


class ShowAaaCommonCriteriaPolicyNameResult(TypedDict):
    """Password length, character requirements, and validity period."""

    policy_name: str
    minimum_length: NotRequired[int]
    maximum_length: NotRequired[int]
    upper_count: NotRequired[int]
    lower_count: NotRequired[int]
    numeric_count: NotRequired[int]
    special_count: NotRequired[int]
    number_of_character_changes: NotRequired[int]
    valid_for: NotRequired[str]


_COUNTS = {
    "Minimum length": "minimum_length",
    "Maximum length": "maximum_length",
    "Upper Count": "upper_count",
    "Lower Count": "lower_count",
    "Numeric Count": "numeric_count",
    "Special Count": "special_count",
}


@register(
    OS.CISCO_IOSXE,
    r"show aaa common-criteria policy name (?P<policy_name>[^\s|]+)",
    doc_template="show aaa common-criteria policy name <policy-name>",
)
class ShowAaaCommonCriteriaPolicyNameParser(
    BaseParser[
        ShowAaaCommonCriteriaPolicyNameResult,
        "ShowAaaCommonCriteriaPolicyNameResultWithNulls",
    ]
):
    """Parse show aaa common-criteria policy name on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.AAA, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowAaaCommonCriteriaPolicyNameResult:
        """Read the CLI output."""
        lines = Lines(output, r"show aaa common-criteria policy name \S+")
        name = lines.expect(r"Policy name:\s*(.+)")
        result = ShowAaaCommonCriteriaPolicyNameResult(policy_name=name[1])
        counts = []
        while row := lines.take(r"[^:]+:\s*.+"):
            counts.append(row[0])
        if counts:
            result.update(
                cast(
                    ShowAaaCommonCriteriaPolicyNameResult,
                    counter_fields(counts, _COUNTS),
                )
            )
        if (value := lines.number(r"Number of character changes\s+(.+)")) is not None:
            result["number_of_character_changes"] = value
        if duration := lines.value(r"Valid for\s+(.+)"):
            result["valid_for"] = duration
        lines.finish()
        return result
