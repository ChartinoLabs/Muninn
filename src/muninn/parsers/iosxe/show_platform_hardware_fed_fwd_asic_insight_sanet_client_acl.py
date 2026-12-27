"""Parse IOS-XE FED Insight identity client ACL rules."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import (
    Priority,
    boolean,
    combine,
    groups,
    report,
)
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, table
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_sanet_client_acl import (  # noqa: E501
        ShowFedInsightSanetClientAclResultWithNulls,
    )

PolicyOid = Annotated[str, SchemaDoc("Client policy object ID.")]


class Rule(TypedDict):
    """ACL match keys, policy actions, and traffic count."""

    vlan_outer: NotRequired[int]
    sa: NotRequired[str]
    source_system_port: NotRequired[str]
    drop: NotRequired[bool]
    identity_client_policy: NotRequired[str]
    ipv4_client_policy_applied: NotRequired[bool]
    ipv6_client_policy_applied: NotRequired[bool]
    override_vlan: NotRequired[int]
    counter: NotRequired[str]
    identity_acl_group_info: NotRequired[str]
    packet_count: NotRequired[int]


class ShowFedInsightSanetClientAclResult(TypedDict):
    """Identity client ACL rules."""

    policies: dict[PolicyOid, dict[Priority, Rule]]


_HEADER = (
    "client_policy_oid priority acl_rule_key_fields acl_rule_action_commands "
    "identity_acl_group_info packet_count"
)

_LABELS = {
    "acl_rule_key_fields": "vlan_outer sa source_system_port",
    "acl_rule_action_commands": (
        "drop identity_client_policy ipv4_client_policy_applied "
        "ipv6_client_policy_applied override_vlan counter"
    ),
}


def _vlan(value: str) -> int | None:
    if not value.startswith("vid:"):
        raise ValueError("Missing VLAN ID label")
    return counter_value(value[4:].strip(), value)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sanet_client_acl",
    doc_template=SWITCH_DOC + "sanet_client_acl",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sanet_client_acl\(\)",
    doc_template=SWITCH_DOC + "sanet_client_acl()",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"sanet_client_acl\((?P<options>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "sanet_client_acl(<options>)",
)
class ShowFedInsightSanetClientAclParser(
    BaseParser[
        ShowFedInsightSanetClientAclResult,
        "ShowFedInsightSanetClientAclResultWithNulls",
    ]
):
    """Parse FED Insight identity client ACL rules."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightSanetClientAclResult:
        """Read identity client ACL rules."""
        lines = report(output)
        result = ShowFedInsightSanetClientAclResult(policies={})
        for group in groups(table(lines, _HEADER), "client_policy_oid"):
            row = combine(group, _LABELS)
            rules = result["policies"].setdefault(row.key("client_policy_oid"), {})
            priority = row.key("priority")
            rule = row.entry(
                Rule,
                drop=boolean,
                ipv4_client_policy_applied=boolean,
                ipv6_client_policy_applied=boolean,
                vlan_outer=_vlan,
            )
            add(rules, priority, rule, row.line)
        lines.finish()
        return result
