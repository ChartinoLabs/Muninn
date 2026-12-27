"""Parse Huawei VRP 'display acl all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import blocks, count, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_acl_all import DisplayAclAllResultWithNulls


AclNumber = Annotated[str, SchemaDoc("Access control list number.")]


class Rule(TypedDict, total=False):
    """Match criteria and optional match count or description."""

    action: str
    protocol: str
    source: str
    source_wildcard: str
    destination: str
    destination_wildcard: str
    destination_port_operator: str
    destination_ports: list[str]
    matches: int
    description: str


class Acl(TypedDict):
    """Named or numbered ACL, including explicit empty rule sets."""

    type: str
    name: NotRequired[str]
    rule_count: NotRequired[int]
    match_order: NotRequired[str]
    step: NotRequired[int]
    rules: dict[SequenceNumber, Rule]


class DisplayAclAllResult(TypedDict):
    """Nonempty count and rules by ACL number."""

    total_nonempty: NotRequired[int]
    acls: dict[AclNumber, Acl]


_HEADER = re.compile(
    r"(.+?) ACL (?:(\S+) )?(\d+)(?: name (\S+))?, (\S+) rules?"
    r"(?:, match-order is (\S+))?"
)
_CRITERIA = re.compile(
    r"(?P<action>\S+)(?: (?!source |destination )(?P<protocol>\S+))?"
    r"(?: source (?P<source>\S+)(?: (?!destination )(?P<source_wildcard>[\d.]+))?)?"
    r"(?: destination (?P<destination>\S+)(?: (?P<destination_wildcard>[\d.]+))?)?"
    r"(?: destination-port (?P<destination_port_operator>\S+) "
    r"(?P<destination_ports>\S+(?: \S+)?))?"
    r"(?: \((?P<matches>\S+) matches\))?"
)


def _rule(text: str, line: str) -> Rule:
    match = _CRITERIA.fullmatch(text)
    if not match:
        raise ValueError(f"Invalid ACL rule: {line}")
    values = {
        key: value for key, value in match.groupdict().items() if populated(value)
    }
    rule = cast(Rule, values)
    if "matches" in values:
        if not values["matches"].isdecimal():
            raise ValueError(f"Invalid ACL match count: {line}")
        rule["matches"] = int(values["matches"])
    if "destination_ports" in values:
        rule["destination_ports"] = values["destination_ports"].split()
    return rule


def _acl(header: re.Match[str], rows: list[str]) -> Acl:
    kind, name, _, suffix, number, order = header.groups()
    entry = Acl(type=kind, rules={})
    if (size := count(number, header[0])) is not None:
        entry["rule_count"] = size
    if populated(name or suffix):
        entry["name"] = name or suffix
    if populated(order):
        entry["match_order"] = order
    for row in rows:
        if step := re.fullmatch(r"Acl's step is (\S+)", row):
            if (value := count(step[1], row)) is not None:
                insert(cast(dict, entry), "step", value, row)
        elif desc := re.fullmatch(r'rule (\d+) description "(.+)"', row):
            if desc[1] not in entry["rules"]:
                raise ValueError(f"Missing described rule: {row}")
            insert(cast(dict, entry["rules"][desc[1]]), "description", desc[2], row)
        elif match := re.fullmatch(r"rule (\d+) (.+)", row):
            insert(entry["rules"], match[1], _rule(match[2], row), row)
        else:
            raise ValueError(f"Unexpected ACL row: {row}")
    return entry


@register(OS.HUAWEI_VRP, "display acl all")
class DisplayAclAllParser(
    BaseParser[DisplayAclAllResult, "DisplayAclAllResultWithNulls"]
):
    """Parse 'display acl all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayAclAllResult:
        """Parse the output of 'display acl all'."""
        rows = lines(output)
        match = re.fullmatch(
            r"Total (?:quantity of nonempty ACL|nonempty acl6) number is (\S+)", rows[0]
        )
        if not match:
            raise ValueError(f"Missing ACL count: {rows[0]}")
        result = DisplayAclAllResult(acls={})
        if (number := count(match[1], rows[0])) is not None:
            result["total_nonempty"] = number
        for header, data in blocks(rows[1:], _HEADER):
            insert(result["acls"], header[3], _acl(header, data), header[0])
        return result
