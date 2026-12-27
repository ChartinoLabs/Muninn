"""Parse 'ip firewall nat print all' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._print_rows import entry, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_firewall_nat_print_all import (
        IpFirewallNatPrintAllResultWithNulls,
    )


class Rule(TypedDict):
    """One NAT rule with its match criteria and action."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    chain: str
    action: NotRequired[str]
    protocol: NotRequired[str]
    in_interface: NotRequired[str]
    out_interface: NotRequired[str]
    in_interface_list: NotRequired[str]
    out_interface_list: NotRequired[str]
    src_address_list: NotRequired[str]
    dst_address: NotRequired[str]
    dst_port: NotRequired[list[str]]
    ipsec_policy: NotRequired[str]
    log_prefix: NotRequired[str]
    src_address: NotRequired[str]
    dst_address_list: NotRequired[str]
    src_port: NotRequired[list[str]]
    log: NotRequired[bool]


class IpFirewallNatPrintAllResult(TypedDict):
    """Firewall NAT rules in evaluation order."""

    rules: list[Rule]


@register(OS.MIKROTIK_ROUTEROS, "ip firewall nat print all without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip firewall nat print all")
class IpFirewallNatPrintAllParser(
    BaseParser[IpFirewallNatPrintAllResult, "IpFirewallNatPrintAllResultWithNulls"]
):
    """Read firewall NAT rules in evaluation order."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.NAT, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> IpFirewallNatPrintAllResult:
        """Parse 'ip firewall nat print all' output."""
        rules = [
            entry(Rule, fields, line)
            for line, fields in print_rows(output, first_field="chain")
        ]
        if not rules:
            raise ValueError("No firewall rules found")
        return {"rules": rules}
