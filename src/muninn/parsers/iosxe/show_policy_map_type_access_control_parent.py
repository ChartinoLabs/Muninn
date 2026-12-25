"""Parse IOS-XE show policy-map type access-control parent output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._inspect import policy_lines
from muninn.parsers.iosxe._policy_map_stats import (
    ClassName,
    PolicyName,
)
from muninn.parsers.iosxe._security import has_value
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_type_access_control_parent import (
        ShowPolicyMapTypeAccessControlParentResultWithNulls,
    )


class AccessClass(TypedDict, total=False):
    """Actions and child policy configured for a class."""

    service_policy: str
    actions: list[str]
    send_response: str


class PolicyMap(TypedDict):
    """Access control policy classes."""

    classes: dict[ClassName, AccessClass]


class ShowPolicyMapTypeAccessControlParentResult(TypedDict):
    """Parent access control policies by name."""

    policy_maps: dict[PolicyName, PolicyMap]


def _class(rows: list[str]) -> AccessClass:
    entry = AccessClass()
    for row in rows:
        if match := re.fullmatch(r"service-policy (\S+)", row):
            if "service_policy" in entry:
                raise ValueError(f"Duplicate child policy: {row}")
            entry["service_policy"] = match[1]
        elif match := re.fullmatch(r"send-response (.+)", row):
            if "send_response" in entry:
                raise ValueError(f"Duplicate response: {row}")
            entry["send_response"] = match[1]
        elif not has_value(row):
            continue
        elif re.fullmatch(r"[a-zA-Z][\w-]*", row):
            entry.setdefault("actions", []).append(row)
        else:
            raise ValueError(f"Unexpected access control action: {row}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show policy-map type access-control parent (?P<access_control>[^\s|]+)",
    doc_template="show policy-map type access-control parent <access-control>",
)
class ShowPolicyMapTypeAccessControlParentParser(
    BaseParser[
        ShowPolicyMapTypeAccessControlParentResult,
        "ShowPolicyMapTypeAccessControlParentResultWithNulls",
    ]
):
    """Parse show policy-map type access-control parent output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapTypeAccessControlParentResult:
        """Read the reported policy-map type access-control parent data."""
        policies: dict[str, PolicyMap] = {}
        lines = policy_lines("\n".join(cli_lines(output, aligned=True)))
        for policy, rows in blocks(
            list(lines.rows), r"Policy Map type access-control (\S+)"
        ):
            entry = PolicyMap(classes={})
            for header, body in blocks(rows, r"Class (\S+)"):
                add(entry["classes"], header[1], _class(body), header[0])
            add(policies, policy[1], entry, policy[0])
        if not policies:
            raise ValueError("Missing access control policy")
        return ShowPolicyMapTypeAccessControlParentResult(policy_maps=policies)
