"""Parse IOS-XE IPv6 MLD snooping configuration."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import add_fields, rows
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_snooping import (
        ShowIpv6MldSnoopingResultWithNulls,
    )


class Settings(TypedDict, total=False):
    """Global or per-VLAN MLD snooping settings."""

    mld_snooping: str
    pim_snooping: str
    mldv2_snooping: str
    mldv2_snooping_minimal: str
    mld_snooping_admin_state: str
    mld_snooping_oper_state: str
    check_hop_count_1: str
    max_response_time: int | str
    listener_message_suppression: str
    tcn_solicit_query: str
    tcn_flood_query_count: int
    mld_immediate_leave: str
    explicit_host_tracking: str
    robustness_variable: int
    last_listener_query_count: int
    last_listener_query_interval: int | str


class ShowIpv6MldSnoopingResult(TypedDict):
    """Snooping configuration by scope."""

    global_settings: Settings
    vlans: NotRequired[dict[VlanId, Settings]]


_COMMON = (
    re.compile(r"Listener message suppression : (?P<listener_message_suppression>.+)"),
    re.compile(r"MLD snooping Oper State : (?P<mld_snooping_oper_state>.+)"),
    re.compile(r"Check Hop-count=1 : (?P<check_hop_count_1>.+)"),
    re.compile(r"MLD snooping : (?P<mld_snooping>.+)"),
    re.compile(r"Robustness variable : (?P<robustness_variable>\S+)"),
    re.compile(r"Last listener query count : (?P<last_listener_query_count>\S+)"),
    re.compile(r"Last listener query interval : (?P<last_listener_query_interval>\S+)"),
)
_GLOBAL = (
    re.compile(r"MLDv2 snooping \(minimal\) : (?P<mldv2_snooping_minimal>.+)"),
    *_COMMON,
    re.compile(r"Global PIM Snooping : (?P<pim_snooping>.+)"),
    re.compile(r"MLDv2 snooping : (?P<mldv2_snooping>.+)"),
    re.compile(r"TCN solicit query : (?P<tcn_solicit_query>.+)"),
    re.compile(r"TCN flood query count : (?P<tcn_flood_query_count>\S+)"),
)
_VLAN = (
    re.compile(r"MLD snooping Admin State : (?P<mld_snooping_admin_state>.+)"),
    re.compile(r"Max Response Time : (?P<max_response_time>\S+)"),
    *_COMMON,
    re.compile(r"Pim Snooping : (?P<pim_snooping>.+)"),
    re.compile(r"MLD immediate leave : (?P<mld_immediate_leave>.+)"),
    re.compile(r"Explicit host tracking : (?P<explicit_host_tracking>.+)"),
)


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 mld snooping vlan (?P<vlan_id>\d+)",
    doc_template="show ipv6 mld snooping vlan <vlan-id>",
)
@register(OS.CISCO_IOSXE, "show ipv6 mld snooping")
class ShowIpv6MldSnoopingParser(
    BaseParser[ShowIpv6MldSnoopingResult, "ShowIpv6MldSnoopingResultWithNulls"]
):
    """Parse show ipv6 mld snooping."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldSnoopingResult:
        """Extract global settings and each printed VLAN block."""
        current: dict[str, object] = {}
        result = ShowIpv6MldSnoopingResult(global_settings=cast(Settings, current))
        patterns = _GLOBAL
        for line in rows(output, "Global MLD Snooping configuration:"):
            if match := re.fullmatch(r"Vlan (\d+):", line):
                vlans = result.setdefault("vlans", {})
                if match[1] in vlans or not current:
                    raise ValueError(f"Unexpected VLAN heading: {line}")
                current = {}
                vlans[match[1]] = cast(Settings, current)
                patterns = _VLAN
            elif not SEPARATOR_DASH_RE.fullmatch(line):
                add_fields(
                    current,
                    line,
                    patterns,
                    "robustness_variable",
                    "tcn_flood_query_count",
                    "last_listener_query_count",
                )
        if not current:
            raise ValueError("Missing MLD snooping settings")
        return result
