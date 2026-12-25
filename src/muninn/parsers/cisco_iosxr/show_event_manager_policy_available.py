"""Parse IOS-XR show event manager policy available output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import integers
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_event_manager_policy_available import (
        ShowEventManagerPolicyAvailableResultWithNulls,
    )


PolicyType = Annotated[str, SchemaDoc("Event manager policy type.")]
PolicyName = Annotated[str, SchemaDoc("Policy filename.")]


class AvailablePolicy(TypedDict):
    """Creation information for a policy file."""

    number: NotRequired[int]
    time_created: NotRequired[str]


class ShowEventManagerPolicyAvailableResult(TypedDict):
    """Available policies by type and filename."""

    policies: dict[PolicyType, dict[PolicyName, AvailablePolicy]]


@register(
    OS.CISCO_IOSXR,
    r"show event manager policy available(?: (?P<policy_type>[^\s|]+))?",
    doc_template="show event manager policy available [<policy-type>]",
)
class ShowEventManagerPolicyAvailableParser(
    BaseParser[
        ShowEventManagerPolicyAvailableResult,
        "ShowEventManagerPolicyAvailableResultWithNulls",
    ]
):
    """Parse show event manager policy available on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowEventManagerPolicyAvailableResult:
        """Return event manager policy available data from the CLI output."""
        lines = Lines(without_prompt(output))
        lines.take(r"No\.\s+Type\s+TimeCreated\s+Name")
        policies: dict[str, dict[str, AvailablePolicy]] = {}
        while lines.line:
            row = lines.require(
                r"(\S+)\s+(\S+)\s+(\w+ \w+\s+\d+ [\d:]+ \d{4}"
                r"|(?i:--?|n/a|none|unknown))\s+(\S+)"
            )
            files = policies.setdefault(row[2], {})
            check_new(files, row[4], row[0])
            entry = cast(AvailablePolicy, integers(row[0], number=row[1]))
            if not placeholder(row[3]):
                entry["time_created"] = row[3]
            files[row[4]] = entry
        if not policies:
            raise ValueError("No available policies")
        return {"policies": policies}
