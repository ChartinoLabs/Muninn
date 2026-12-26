"""Parse 'show wireless tag policy summary' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._wireless_summary import WirelessSummaryEntry, wireless_summary

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_tag_policy_summary import (
        ShowWirelessTagPolicySummaryResultWithNulls,
    )

PolicyTagName = Annotated[str, SchemaDoc("Policy Tag name.")]


class ShowWirelessTagPolicySummaryResult(TypedDict):
    """Policy Tags keyed by name and their reported count."""

    number_of_policy_tags: NotRequired[int]
    policy_tags: dict[PolicyTagName, WirelessSummaryEntry]


@register(OS.CISCO_IOSXE, "show wireless tag policy summary")
class ShowWirelessTagPolicySummaryParser(
    BaseParser[
        ShowWirelessTagPolicySummaryResult,
        "ShowWirelessTagPolicySummaryResultWithNulls",
    ]
):
    """Parse the Policy Tag summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessTagPolicySummaryResult:
        """Keep names with or without descriptions."""
        # A name wider than its column pushes the description to the right.
        # Give the shared reader the same layout as a wrapped description.
        rows = output.splitlines()
        for i, row in enumerate(rows):
            if header := re.fullmatch(r"\s*Policy Tag Name\s+(Description)\s*", row):
                start = header.start(1)
                for j in range(i + 2, len(rows)):
                    wide = re.fullmatch(
                        rf"(\S{{{start},}})(?:\s+(.+))?", rows[j].rstrip()
                    )
                    if wide and (
                        wide[2] or j + 1 == len(rows) or rows[j + 1][:start].strip()
                    ):
                        rows[j] = wide[1] + "\n" + " " * start + (wide[2] or "-")
                break
        count, entries = wireless_summary("\n".join(rows), cls.command, "Policy Tag")
        result = ShowWirelessTagPolicySummaryResult(policy_tags=entries)
        if count is not None:
            result["number_of_policy_tags"] = count
        return result
