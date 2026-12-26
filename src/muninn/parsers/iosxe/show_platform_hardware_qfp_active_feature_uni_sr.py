"""Parse IOS-XE QFP unicast service reflect rules."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    cli_lines,
    named_blocks,
    number_fields,
)
from muninn.parsers.iosxe._qfp_fields import fields
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_uni_sr import (
        ShowQfpUniSrResultWithNulls,
    )


RuleAddress = Annotated[str, SchemaDoc("Replica rule hardware address.")]


class MatchCounts(TypedDict, total=False):
    """Reported matches for a replica node."""

    octets: int
    packets: int


class ReplicaNode(TypedDict, total=False):
    """Replica node addresses and match counters."""

    source_filter: str
    translated_source: str
    translated_destination: str
    match: MatchCounts


class ReflectRule(TypedDict, total=False):
    """Unicast service reflect rule and its individual replica nodes."""

    vif_name: str
    vif_if_handle: int
    ingress_name: str
    ingress_if_handle: int
    replica_count: int
    hash_val: int
    prefix: str
    replica_nodes: dict[RuleAddress, ReplicaNode]


class ShowQfpUniSrResult(TypedDict):
    """Service reflect rules grouped by virtual interface."""

    interfaces: dict[InterfaceName, dict[RuleAddress, ReflectRule]]


def _address(lines: Lines) -> str:
    return lines.expect(r"replica rule HW addr:\s+(0[xX][\da-fA-F]+)")[1]


def _node(rows: list[str]) -> tuple[str, ReplicaNode]:
    lines = Lines.from_rows(rows)
    settings = []
    while lines.rows and not lines.next_line.startswith("replica rule HW addr:"):
        settings.append(lines.rows.popleft())
    node = fields(settings, ReplicaNode)
    address = _address(lines)
    if row := lines.take(rf"match:\s+octets(?:\s+{NUMBER})?\s+packets(?:\s+{NUMBER})?"):
        node["match"] = cast(MatchCounts, number_fields(row, "octets", "packets"))
    lines.finish()
    return address, node


def _rule(rows: list[str], name: str) -> tuple[str, ReflectRule]:
    lines = Lines.from_rows(rows)
    settings = []
    while lines.rows and not lines.next_line.startswith("replica rule HW addr:"):
        settings.append(lines.rows.popleft())
    address = _address(lines)
    while lines.rows and lines.next_line != "replica node info:":
        settings.append(lines.rows.popleft())
    rule = fields(settings, ReflectRule)
    if "vif_name" in rule:
        rule["vif_name"] = canonical_interface_name(rule["vif_name"], os=OS.CISCO_IOSXE)
        if rule["vif_name"] != name:
            raise ValueError(f"Unexpected vif name: {rule['vif_name']}")
    if "ingress_name" in rule:
        rule["ingress_name"] = canonical_interface_name(
            rule["ingress_name"], os=OS.CISCO_IOSXE
        )
    for _, body in blocks(list(lines.rows), "replica node info:"):
        key, node = _node(body)
        add(
            rule.setdefault("replica_nodes", {}),
            key,
            node,
            f"replica rule HW addr: {key}",
        )
    return address, rule


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature uni-sr")
class ShowQfpUniSrParser(BaseParser[ShowQfpUniSrResult, "ShowQfpUniSrResultWithNulls"]):
    """Parse QFP unicast service reflect rules."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpUniSrResult:
        """Index rules and nodes separately to retain multiple translations."""
        interfaces: dict[str, dict[str, ReflectRule]] = {}
        for vif, rows in named_blocks(
            cli_lines(output), re.compile(rf"({INTERFACE_NAME}):")
        ).items():
            name = canonical_interface_name(vif, os=OS.CISCO_IOSXE)
            rules: dict[str, ReflectRule] = {}
            for _, body in blocks(rows, "unicast service reflect info:"):
                address, rule = _rule(body, name)
                add(rules, address, rule, f"replica rule HW addr: {address}")
            if not rules:
                raise ValueError(f"Missing reflect rules for {vif}")
            add(interfaces, name, rules, vif)
        return {"interfaces": interfaces}
