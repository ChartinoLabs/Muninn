"""Parse IOS-XR `show access-lists`."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_access_lists import (
        ShowAccessListsResultWithNulls,
    )

AclFamily = Annotated[
    str, SchemaDoc("Access list family, such as `ipv4`, `ipv6` or `ethernet-services`.")
]
AclName = Annotated[str, SchemaDoc("Access list name.")]


class Rule(TypedDict):
    """Access list rule."""

    action: str
    protocol: NotRequired[str]
    match: str
    matches: NotRequired[int]


class ShowAccessListsResult(TypedDict):
    """Rules by address family, list name and sequence."""

    access_lists: dict[AclFamily, dict[AclName, dict[SequenceNumber, Rule]]]


def _lines(output: str) -> Iterator[str]:
    """Collect indented continuations of sequenced ACL rules."""
    rule = ""
    indent = 0
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        depth = len(raw) - len(raw.lstrip())
        if (
            rule
            and depth > indent
            and not re.match(r"^(?:\d+\s|\S+ access-list |[%*])", line)
            and "#" not in line
        ):
            rule += " " + line
            continue
        if rule:
            yield rule
            rule = ""
        if re.match(r"^\d+(?:\s|$)", line):
            rule = line
            indent = depth
        else:
            yield line
    if rule:
        yield rule


def _rule(line: str, family: str) -> tuple[str, Rule]:
    seq, action, expression = line.split(maxsplit=2)
    rule = Rule(action=action, match=expression)
    if action in {"permit", "deny"}:
        if family in {"ipv4", "ipv6"}:
            rule["protocol"], rule["match"] = expression.split(maxsplit=1)
        if len(rule["match"].split()) < 2:
            raise ValueError(f"Invalid ACL rule: {line}")
        if counted := re.fullmatch(r"(.+?) \((\d+) match(?:es)?\)", rule["match"]):
            rule["match"] = counted[1]
            rule["matches"] = int(counted[2])
    return seq, rule


@register(OS.CISCO_IOSXR, "show access-lists afi-all")
@register(OS.CISCO_IOSXR, "show access-lists ethernet-services")
class ShowAccessListsParser(
    BaseParser[ShowAccessListsResult, "ShowAccessListsResultWithNulls"]
):
    """Parse show access-lists."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ACL})

    @classmethod
    def parse(cls, output: str) -> ShowAccessListsResult:
        """Extract access-lists data."""
        lists: dict[str, dict[str, dict[str, Rule]]] = {}
        family = ""
        rules: dict[str, Rule] | None = None
        for line in _lines(output):
            if match := re.fullmatch(r"([\w-]+) access-list (.+)", line):
                family, name = match.groups()
                rules = lists.setdefault(family, {}).setdefault(name, {})
            elif line.endswith(" access-list") and len(line.split()) == 2:
                raise ValueError("Missing ACL name")
            elif rules is not None and re.match(r"^\d+(?:\s|$)", line):
                seq, rule = _rule(line, family)
                if seq in rules:
                    raise ValueError(f"Invalid ACL rule: {line}")
                rules[seq] = rule
        if not lists:
            raise ValueError("Missing access lists")
        return {"access_lists": lists}
