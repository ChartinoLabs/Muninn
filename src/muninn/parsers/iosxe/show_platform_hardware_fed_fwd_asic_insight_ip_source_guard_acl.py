"""Parse IOS-XE FED Insight IP source guard ACL rules."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_insight_acl import Priority, boolean, combine, groups
from muninn.parsers.iosxe._fed_insight_l2l3 import (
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
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_ip_source_guard_acl import (  # noqa: E501
        ShowFedInsightIpSourceGuardAclResultWithNulls,
    )


class Rule(TypedDict):
    """Guard match criteria, drop action, and counters."""

    ssp: NotRequired[str]
    ipv4_sip: NotRequired[str]
    ipv4_sip_mask: NotRequired[str]
    ipv6_sip: NotRequired[str]
    ipv6_sip_mask: NotRequired[str]
    source_mac: NotRequired[str]
    source_mac_mask: NotRequired[str]
    vlan: NotRequired[int]
    protocol: NotRequired[int | str]
    dport: NotRequired[int]
    sport: NotRequired[int]
    drop: NotRequired[bool]
    icmpv6_type: NotRequired[int]
    hit_count: NotRequired[int]
    counter_oid: NotRequired[str]


class ShowFedInsightIpSourceGuardAclResult(TypedDict):
    """IP source guard ACL rules."""

    rules: dict[Priority, Rule]


_IPV4 = (
    "priority ssp ipv4_sip source_mac vlan protocol dport sport drop hit_count "
    "counter_oid"
)
_DUAL = (
    "priority ssp ipv4_sip ipv6_sip source_mac vlan protocol dport sport drop "
    "icmpv6_type hit_count counter_oid"
)


def _rule(group: list[Row]) -> Row:
    for row in group:
        for name in ("ipv4_sip", "ipv6_sip", "source_mac"):
            cell = row.fields.get(name, "")
            if is_placeholder(cell):
                continue
            label, sep, value = cell.partition(":")
            if not sep:
                raise ValueError(f"Invalid address field: {row.line}")
            if label.strip() == "Mask":
                del row.fields[name]
                row.fields[name + "_mask"] = value.strip()
            elif label.strip() == ("Mac" if name == "source_mac" else "IP"):
                row.fields[name] = value.strip()
            else:
                raise ValueError(f"Unexpected address label: {row.line}")
    return combine(group)


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ip_source_guard_acl",
    doc_template=SWITCH_DOC + "ip_source_guard_acl",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"ip_source_guard_acl\((?P<devid>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "ip_source_guard_acl(<devid>)",
)
class ShowFedInsightIpSourceGuardAclParser(
    BaseParser[
        ShowFedInsightIpSourceGuardAclResult,
        "ShowFedInsightIpSourceGuardAclResultWithNulls",
    ]
):
    """Parse FED Insight IP source guard ACL rules."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightIpSourceGuardAclResult:
        """Read IP source guard ACL rules."""
        lines = insight_lines(output)
        lines.take(r"SSP\s*:\s*Source system port")
        lines.take(r"DPort:\s*Destination port")
        lines.take(r"SPort:\s*Source port")
        rules: dict[str, Rule] = {}
        for group in groups(table(lines, _IPV4, _DUAL), "priority"):
            row = _rule(group)
            priority = row.key("priority")
            add(rules, priority, row.entry(Rule, drop=boolean), row.line)
        lines.finish()
        return {"rules": rules}
