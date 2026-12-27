"""Parse IOS-XE FED static and dynamic NAT rules."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_access import VrfId, fed_lines, yes_no
from ._fed_route_nat import nat_rows, total
from ._fields import add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_nat_rules import (
        ShowFedNatRulesResultWithNulls,
    )


RuleId = Annotated[str, SchemaDoc("NAT rule ID.")]


class StaticRule(TypedDict, total=False):
    """Local and global endpoints of a static mapping."""

    type: str
    domain: str
    protocol: str
    local_ip: str
    local_port: int
    global_ip: str
    global_port: int
    network: int


class DynamicRule(TypedDict, total=False):
    """ACL, pool, and overload configuration."""

    type: str
    acl: str
    pool_or_interface_ip: str
    overload: bool


class StaticRules(TypedDict):
    """Static rules by VRF and ID."""

    vrfs: dict[VrfId, dict[RuleId, StaticRule]]
    number_of_rules: NotRequired[int]


class DynamicRules(TypedDict):
    """Dynamic rules by VRF and ID."""

    vrfs: dict[VrfId, dict[RuleId, DynamicRule]]
    number_of_rules: NotRequired[int]


class ShowFedNatRulesResult(TypedDict):
    """Rule tables with separate totals."""

    static: NotRequired[StaticRules]
    dynamic: NotRequired[DynamicRules]


def _static(lines: Lines) -> StaticRules:
    lines.expect("STATIC Rules:")
    section = StaticRules(vrfs={})
    for row in nat_rows(
        lines,
        "Rule ID | Type | Domain | VRF | Protocol | "
        "Local IP | Port | Global IP | Port | Network |",
        "id type domain vrf protocol local_ip local_port global_ip global_port network",
    ):
        rules = section["vrfs"].setdefault(row.key("vrf"), {})
        add(rules, row.key("id"), row.entry(StaticRule), row.line)
    count = total(lines, "Rules", populated=bool(section["vrfs"]))
    if count is not None:
        section["number_of_rules"] = count
    return section


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) nat rules",
    doc_template="show platform software fed switch <switch> nat rules",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) nat rules",
    doc_template="show platform software fed <mode> nat rules",
)
class ShowFedNatRulesParser(
    BaseParser[ShowFedNatRulesResult, "ShowFedNatRulesResultWithNulls"]
):
    """Parse FED static and dynamic NAT rules."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedNatRulesResult:
        """Read static and dynamic NAT rules."""
        lines = fed_lines(output)
        result = ShowFedNatRulesResult()
        if lines.next_line == "STATIC Rules:":
            result["static"] = _static(lines)
            if not lines.rows:
                return result
        lines.expect("DYNAMIC Rules:")
        dynamic = DynamicRules(vrfs={})
        for row in nat_rows(
            lines,
            "Rule ID | Type | VRF | Acl | Pool/Interface_IP | Overload |",
            "id type vrf acl pool_or_interface_ip overload",
        ):
            rules = dynamic["vrfs"].setdefault(row.key("vrf"), {})
            key = row.key("id")
            overload = row.fields.pop("overload")
            rule = row.entry(DynamicRule)
            if not is_placeholder(overload):
                rule["overload"] = yes_no(overload, row.line)
            add(rules, key, rule, row.line)
        count = total(lines, "Rules", populated=bool(dynamic["vrfs"]))
        if count is not None:
            dynamic["number_of_rules"] = count
        lines.finish()
        result["dynamic"] = dynamic
        return result
