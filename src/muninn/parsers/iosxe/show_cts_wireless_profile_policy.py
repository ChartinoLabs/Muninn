"""IOS-XE CTS wireless policy profiles."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_wireless_profile_policy import (
        ShowCtsWirelessProfilePolicyResultWithNulls,
    )

ProfileName = Annotated[str, SchemaDoc("Wireless policy profile name.")]


class CtsPolicy(TypedDict, total=False):
    """Enforcement, tagging, and default security group tag."""

    role_based_enforcement: str
    inline_tagging: str
    default_sgt: int


class ShowCtsWirelessProfilePolicyResult(TypedDict):
    """CTS settings by policy profile name."""

    policy_profiles: dict[ProfileName, CtsPolicy]


def _policy(lines: Lines) -> CtsPolicy:
    lines.expect("CTS")
    policy = CtsPolicy()
    if enforcement := lines.value(r"Role-based enforcement\s*:\s*(.*)"):
        policy["role_based_enforcement"] = enforcement
    if tagging := lines.value(r"Inline-tagging\s*:\s*(.*)"):
        policy["inline_tagging"] = tagging
    if row := lines.take(r"Default SGT\s*:\s*(.*)"):
        if row[1].casefold() != "not-defined":
            if (sgt := counter_value(row[1], row[0])) is not None:
                policy["default_sgt"] = sgt
    if not policy:
        raise ValueError(f"Missing CTS settings: {lines.next_line}")
    return policy


@register(
    OS.CISCO_IOSXE,
    r"show cts wireless profile policy (?P<policy>[^\s|]+)",
    doc_template="show cts wireless profile policy <policy>",
)
class ShowCtsWirelessProfilePolicyParser(
    BaseParser[
        ShowCtsWirelessProfilePolicyResult,
        "ShowCtsWirelessProfilePolicyResultWithNulls",
    ]
):
    """Parse wireless CTS policy profiles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.WIRELESS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCtsWirelessProfilePolicyResult:
        """Keep all profiles in the CLI output."""
        lines = Lines(output, r"show cts wireless profile policy \S+")
        profiles: dict[str, CtsPolicy] = {}
        while lines.rows:
            header = lines.expect(r"Policy Profile Name\s*:\s*(.+)")
            add(profiles, header[1], _policy(lines), header[0])
        return {"policy_profiles": profiles}
