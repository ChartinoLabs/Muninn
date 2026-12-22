"""Parser for 'show rpl route-policy' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rpl_route_policy import (
        ShowRplRoutePolicyResultWithNulls,
    )

MatchAttribute = Annotated[
    str, SchemaDoc("Match attribute in lowercase with words separated by underscores.")
]
SetAttribute = Annotated[
    str,
    SchemaDoc(
        "Attribute set by the policy in lowercase with words separated by underscores."
    ),
]
PolicyName = Annotated[str, SchemaDoc("Route policy name.")]


class RoutePolicy(TypedDict):
    """One route policy.

    Attributes:
        statements: Every statement, indentation removed, in order.
        conditions: The text between ``if``/``elseif`` and ``then``, in order.
        references: Names of the sets each condition matches against, by kind
            (``as_path``, ``destination``, ``community``, ``extcommunity_rt``, ...).
        set_actions: The values each ``set`` statement gives, by attribute
            (``local_preference``, ``community``, ``extcommunity_color``, ...).
        applied_policies: Policies run with ``apply``.
        prepend_as_path: Arguments of each ``prepend as-path`` statement.
        terminal_actions: ``pass``, ``drop`` and ``done``, as they first appear.
        comments: Comment lines (``#``), without the ``#``.
    """

    statements: list[str]
    conditions: NotRequired[list[str]]
    references: NotRequired[dict[MatchAttribute, list[str]]]
    set_actions: NotRequired[dict[SetAttribute, list[str]]]
    applied_policies: NotRequired[list[str]]
    prepend_as_path: NotRequired[list[str]]
    terminal_actions: NotRequired[list[str]]
    comments: NotRequired[list[str]]


class ShowRplRoutePolicyResult(TypedDict):
    """Schema for 'show rpl route-policy' parsed output, keyed by policy name."""

    policies: dict[PolicyName, RoutePolicy]


# "route-policy NAME" or "route-policy NAME($a, $b)"
_POLICY_RE = re.compile(r"^route-policy (?P<name>\S+?)(?:\(.*\))?$")
_CONDITION_RE = re.compile(r"^(?:if|elseif) (?P<condition>.+) then$")
# "as-path in NAME", "destination in NAME", "community matches-any NAME",
# "extcommunity rt matches-every NAME". An inline "(...)" list is not a set name.
_REFERENCE_RE = re.compile(
    r"(?P<kind>as-path|destination|source|next-hop|community|large-community"
    r"|extcommunity (?:rt|soo|color|cost|bandwidth)|rd|tag|med|orf prefix)"
    r" (?:in|matches-any|matches-every|matches-within|is)"
    r" (?P<name>[A-Za-z_][\w.-]*)"
)
# Attributes named by two words, e.g. "set extcommunity color X".
_TWO_WORD = ("extcommunity", "large-community", "path-selection")
_TERMINAL = ("pass", "drop", "done")


def _key(text: str) -> str:
    return re.sub(r"[^0-9a-z]+", "_", text.lower()).strip("_")


def _set_action(statement: str) -> tuple[str, str] | None:
    """Return ``(attribute, value)`` for a ``set`` statement."""
    words = statement.split()
    if words[0] != "set" or len(words) < 3:  # noqa: PLR2004 - "set <attribute> <value>"
        return None
    if words[1] in _TWO_WORD and len(words) > 3:  # noqa: PLR2004
        return _key(f"{words[1]} {words[2]}"), " ".join(words[3:])
    return _key(words[1]), " ".join(words[2:])


def _add(policy: dict[str, Any], field: str, value: str) -> None:
    policy.setdefault(field, []).append(value)


def _record(policy: dict[str, Any], statement: str) -> None:
    """Record what *statement* tells about *policy*."""
    if statement.startswith("#"):
        _add(policy, "comments", statement.lstrip("#").strip())
        return
    policy["statements"].append(statement)
    if condition := _CONDITION_RE.match(statement):
        _add(policy, "conditions", condition["condition"])
        for match in _REFERENCE_RE.finditer(condition["condition"]):
            refs = policy.setdefault("references", {})
            names = refs.setdefault(_key(match["kind"]), [])
            if match["name"] not in names:
                names.append(match["name"])
    elif action := _set_action(statement):
        policy.setdefault("set_actions", {}).setdefault(action[0], []).append(action[1])
    elif statement.startswith("apply "):
        _add(policy, "applied_policies", statement.split(None, 1)[1])
    elif statement.startswith("prepend as-path "):
        _add(policy, "prepend_as_path", statement.split(None, 2)[2])
    elif statement in _TERMINAL and statement not in policy.get("terminal_actions", []):
        _add(policy, "terminal_actions", statement)


@register(OS.CISCO_IOSXR, "show rpl route-policy")
class ShowRplRoutePolicyParser(
    BaseParser[ShowRplRoutePolicyResult, "ShowRplRoutePolicyResultWithNulls"]
):
    """Parser for 'show rpl route-policy' on Cisco IOS-XR.

    Example output:
        Listing for all Route Policy objects

        route-policy FILTER-AS-PATH
          if as-path in AS-PATH-LIST-1 then
            pass
          else
            drop
          endif
        end-policy
        !
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRplRoutePolicyResult:
        """Parse 'show rpl route-policy' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Every route policy, keyed by name.

        Raises:
            ValueError: If no route policy is found in the output.
        """
        policies: dict[str, dict[str, Any]] = {}
        policy: dict[str, Any] | None = None
        for line in map(str.strip, output.splitlines()):
            if match := _POLICY_RE.match(line):
                policy = policies.setdefault(match["name"], {"statements": []})
            elif line == "end-policy":
                policy = None
            elif policy is not None and line:
                _record(policy, line)
        if not policies:
            msg = "No route policies found in output"
            raise ValueError(msg)
        return {"policies": cast(dict[str, RoutePolicy], policies)}
