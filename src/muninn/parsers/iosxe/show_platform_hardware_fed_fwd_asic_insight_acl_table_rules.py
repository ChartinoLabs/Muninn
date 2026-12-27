"""Parse IOS-XE FED Insight ACL rules by priority."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import Priority, boolean, combine, groups
from muninn.parsers.iosxe._fed_insight_l2l3 import (
    IDENTIFIER,
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    Row,
    insight_lines,
    table,
)
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_acl_table_rules import (  # noqa: E501
        ShowFedInsightAclTableRulesResultWithNulls,
    )


class MatchKey(TypedDict):
    """Match type with the printed value and bit mask."""

    key_type: str
    value: NotRequired[str]
    mask: NotRequired[str]


class Action(TypedDict):
    """Action and its scalar data or object reference."""

    action_type: str
    action_data: NotRequired[str | bool]
    oid: NotRequired[str]


class Rule(TypedDict):
    """Match keys and actions can repeat in each independent column."""

    acl_rule_counter_pkts: NotRequired[int]
    match_keys: NotRequired[list[MatchKey]]
    actions: NotRequired[list[Action]]


class ShowFedInsightAclTableRulesResult(TypedDict):
    """ACL rules by priority."""

    acl_oid: str
    acl_cookie: NotRequired[str]
    rules: dict[Priority, Rule]


_HEADER = (
    "rule_priority acl_rule_match_keys acl_rule_action_fields acl_rule_counter_pkts"
)


def _items(group: list[Row], column: str, start: str, labels: str) -> list[Row]:
    """Read one vertical sequence independently of the neighboring column."""
    items: list[Row] = []
    for row in group:
        cell = row.fields.pop(column)
        if is_placeholder(cell):
            continue
        name, sep, value = cell.partition(":")
        if not sep:
            raise ValueError(f"Missing label: {row.line}")
        if name == start and not is_placeholder(value.strip()):
            items.append(Row(row.line, {start.replace("-", "_"): value.strip()}))
        elif items and name in labels.split():
            add(items[-1].fields, name.replace("-", "_"), value.strip(), row.line)
            items[-1].line += "\n" + row.line
        else:
            raise ValueError(f"Unexpected {column}: {row.line}")
    return items


def _action(row: Row) -> Action:
    action = Action(action_type=row.fields["action_type"])
    data = row.fields.get("action_data", "")
    if is_placeholder(data):
        return action
    if action["action_type"] == "COUNTER":
        ref = re.fullmatch(rf"\['OID':\s*'({IDENTIFIER})'\]", data)
        if not ref:
            raise ValueError(f"Invalid counter reference: {row.line}")
        action["oid"] = ref[1]
    elif action["action_type"] == "SUPPRESS_MAC_LEARNING" or data.lower() in {
        "true",
        "false",
    }:
        try:
            action["action_data"] = boolean(data)
        except ValueError as exc:
            raise ValueError(f"Invalid action flag: {row.line}") from exc
    else:
        action["action_data"] = data
    return action


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"acl_table_rules\((?P<acl_oid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "acl_table_rules(<acl-oid>)",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"acl_table_rules\((?P<acl_oid>[^()|\s]+)\)",
    doc_template=MODE_DOC + "acl_table_rules(<acl-oid>)",
)
class ShowFedInsightAclTableRulesParser(
    BaseParser[
        ShowFedInsightAclTableRulesResult, "ShowFedInsightAclTableRulesResultWithNulls"
    ]
):
    """Parse FED Insight ACL rules by priority."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightAclTableRulesResult:
        """Read ACL rules by priority."""
        lines = insight_lines(output)
        lines.expect(r"\+-+\+")
        title = lines.expect(
            rf"\|\s*ACL Table Rules \(acl-oid : ({IDENTIFIER})"
            r"(?:, acl-cookie : (.*?))?\)\s*\|"
        )
        lines.expect(r"\+-+\+")
        result = ShowFedInsightAclTableRulesResult(acl_oid=title[1], rules={})
        if title[2] and not is_placeholder(title[2].strip()):
            result["acl_cookie"] = title[2].strip()
        for group in groups(table(lines, _HEADER), "rule_priority"):
            keys = _items(group, "acl_rule_match_keys", "key-type", "value mask")
            actions = _items(
                group, "acl_rule_action_fields", "action-type", "action-data"
            )
            row = combine(group)
            priority = row.key("rule_priority")
            rule = row.entry(Rule)
            if keys:
                rule["match_keys"] = [key.entry(MatchKey) for key in keys]
            if actions:
                rule["actions"] = [_action(action) for action in actions]
            add(result["rules"], priority, rule, row.line)
        lines.finish()
        return result
