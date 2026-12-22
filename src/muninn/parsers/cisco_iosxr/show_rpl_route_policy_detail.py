"""Parser for 'show rpl route-policy <name> detail' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_rpl_route_policy import (
    PolicyName,
    RoutePolicy,
    ShowRplRoutePolicyParser,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rpl_route_policy_detail import (
        ShowRplRoutePolicyDetailResultWithNulls,
    )

SetType = Annotated[
    str, SchemaDoc("Set type and optional subtype separated by underscores.")
]
SetName = Annotated[str, SchemaDoc("RPL set name.")]


class RplSet(TypedDict):
    """Schema for one named set a policy references."""

    elements: list[str]
    comments: NotRequired[list[str]]


class ShowRplRoutePolicyDetailResult(TypedDict):
    """Schema for 'show rpl route-policy <name> detail' parsed output."""

    policies: dict[PolicyName, RoutePolicy]
    sets: NotRequired[dict[SetType, dict[SetName, RplSet]]]


# "as-path-set NAME", "prefix-set NAME", "extcommunity-set rt NAME", ...
_SET_RE = re.compile(
    r"^(?P<type>[a-z-]+?)-set(?: (?P<subtype>[a-z-]+))? (?P<name>\S+)$"
)


def _set_type(kind: str, subtype: str | None) -> str:
    """Return the set type key, e.g. ``as_path`` or ``extcommunity_rt``."""
    return "_".join(part for part in (kind, subtype) if part).replace("-", "_")


@register(OS.CISCO_IOSXR, r"show rpl route-policy (?P<policy>\S+) detail")
class ShowRplRoutePolicyDetailParser(
    BaseParser[
        ShowRplRoutePolicyDetailResult, "ShowRplRoutePolicyDetailResultWithNulls"
    ]
):
    """Parser for 'show rpl route-policy <name> detail' on Cisco IOS-XR.

    The detail view prints the policy together with every policy it applies
    and every named set it references. Policies are parsed as by
    'show rpl route-policy'; sets are grouped by type (``prefix``,
    ``as_path``, ``community``, ``extcommunity_rt``, ...) and keyed by name,
    each with its elements in order and any ``#`` comment lines.

    Example output::

        as-path-set AS-FROM-PEER
          ios-regex '_64512_'
        end-set
        !
        route-policy FROM-PEER
          if as-path in AS-FROM-PEER then
            pass
          endif
        end-policy
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def _parse_sets(cls, output: str) -> dict[str, dict[str, RplSet]]:
        """Collect every named set block in the output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Sets grouped by type and keyed by name.
        """
        sets: dict[str, dict[str, RplSet]] = {}
        current: RplSet | None = None
        for line in map(str.strip, output.splitlines()):
            if current is None:
                match = _SET_RE.match(line)
                if match:
                    kind = _set_type(match["type"], match["subtype"])
                    current = sets.setdefault(kind, {}).setdefault(
                        match["name"], {"elements": []}
                    )
                continue
            if line == "end-set":
                current = None
            elif line.startswith("#"):
                current.setdefault("comments", []).append(line.lstrip("#").strip())
            elif line:
                current["elements"].append(line.rstrip(",").strip())
        return sets

    @classmethod
    def parse(cls, output: str) -> ShowRplRoutePolicyDetailResult:
        """Parse 'show rpl route-policy <name> detail' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            The policies shown, keyed by name, and the sets they reference.

        Raises:
            ValueError: If no route policy is found in the output.
        """
        policies = ShowRplRoutePolicyParser.parse(output)
        result: ShowRplRoutePolicyDetailResult = {"policies": policies["policies"]}
        sets = cls._parse_sets(output)
        if sets:
            result["sets"] = sets
        return result
