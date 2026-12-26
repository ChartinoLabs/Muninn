"""Parse show wireless profile policy summary on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import (
    WORDS,
    PolicyProfile,
    aligned_row,
    fields,
    heading,
    read_count,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_profile_policy_summary import (
        ShowWirelessProfilePolicySummaryResultWithNulls,
    )


class Profile(TypedDict):
    """Description and status of one policy profile."""

    description: NotRequired[str]
    status: NotRequired[str]


class ShowWirelessProfilePolicySummaryResult(TypedDict):
    """Policy profiles by name and reported total."""

    number_of_policy_profiles: NotRequired[int]
    policy_profiles: dict[PolicyProfile, Profile]


@register(OS.CISCO_IOSXE, "show wireless profile policy summary")
class ShowWirelessProfilePolicySummaryParser(
    BaseParser[
        ShowWirelessProfilePolicySummaryResult,
        "ShowWirelessProfilePolicySummaryResultWithNulls",
    ]
):
    """Parse show wireless profile policy summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessProfilePolicySummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        count = read_count(lines, "Number of Policy Profiles")
        columns = lines.next_line
        header = heading(lines, "Policy Profile Name Description Status")
        profiles: dict[str, Profile] = {}
        for line in table(lines, header, count):
            row = aligned_row(
                rf"(\S+)(?:\s+(?P<description>.+?))?\s{{2,}}(?P<status>{CELL})",
                line,
                columns,
                "Description",
                "Status",
                token_pattern=WORDS,
            )
            add(profiles, row[1], cast(Profile, fields(row)), line)
        result = ShowWirelessProfilePolicySummaryResult(policy_profiles=profiles)
        if count is not None:
            result["number_of_policy_profiles"] = count
        return result
