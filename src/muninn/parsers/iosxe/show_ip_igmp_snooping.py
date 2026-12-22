"""Parse IOS-XE show ip igmp snooping."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import missing
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping import (
        ShowIpIgmpSnoopingResultWithNulls,
    )


class Settings(TypedDict, total=False):
    """Global or per-VLAN snooping settings."""

    admin_state: str
    oper_state: str
    igmpv3_snooping: str
    igmpv2_immediate_leave: str
    explicit_host_tracking: str
    report_suppression: str
    eht_db_limit: int
    eht_db_count: int
    tcn_solicit_query: str
    tcn_flood_query_count: int
    robustness_variable: int
    last_member_query_count: int
    last_member_query_interval: int
    check_ttl_1: str
    check_router_alert_option: str


class ShowIpIgmpSnoopingResult(TypedDict):
    """Snooping configuration by scope."""

    global_settings: NotRequired[Settings]
    vlans: NotRequired[dict[VlanId, Settings]]


def _setting(settings: Settings, key: str, value: str) -> None:
    match key:
        case "IGMP snooping Admin State":
            settings["admin_state"] = value
        case "IGMP snooping Oper State":
            settings["oper_state"] = value
        case "IGMPv3 snooping":
            settings["igmpv3_snooping"] = value
        case "IGMPv2 immediate leave":
            settings["igmpv2_immediate_leave"] = value
        case "Explicit host tracking":
            settings["explicit_host_tracking"] = value
        case "Report suppression":
            settings["report_suppression"] = value
        case "TCN solicit query":
            settings["tcn_solicit_query"] = value
        case "Check TTL=1":
            settings["check_ttl_1"] = value
        case "Check Router-Alert-Option":
            settings["check_router_alert_option"] = value
        case _:
            _counts(settings, key, value)


def _counts(settings: Settings, key: str, value: str) -> None:
    match key:
        case "EHT DB limit/count":
            limit, count = value.split("/")
            settings.update(eht_db_limit=int(limit), eht_db_count=int(count))
        case "TCN flood query count":
            settings["tcn_flood_query_count"] = int(value)
        case "Robustness variable":
            settings["robustness_variable"] = int(value)
        case "Last member query count":
            settings["last_member_query_count"] = int(value)
        case "Last member query interval":
            settings["last_member_query_interval"] = int(value)


@register(OS.CISCO_IOSXE, "show ip igmp snooping")
class ShowIpIgmpSnoopingParser(
    BaseParser[ShowIpIgmpSnoopingResult, "ShowIpIgmpSnoopingResultWithNulls"]
):
    """Parse show ip igmp snooping."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingResult:
        """Extract show ip igmp snooping data."""
        global_settings = Settings()
        vlans: dict[str, Settings] = {}
        current = global_settings
        for raw in output.splitlines():
            line = raw.strip()
            if re.match(r"Vlan (?:\d|\S+:$)", line):
                match = re.fullmatch(r"Vlan (\d+):", line)
                if not match:
                    raise ValueError(f"Invalid VLAN header: {line}")
                current = vlans.setdefault(match[1], Settings())
            elif line == "Global IGMP Snooping configuration:":
                current = global_settings
            elif ":" in line:
                key, value = line.split(":", 1)
                if not missing(value.strip()):
                    _setting(current, key.strip(), value.strip())
        if not global_settings and not any(vlans.values()):
            raise ValueError("No snooping settings found")
        result = ShowIpIgmpSnoopingResult()
        if global_settings:
            result["global_settings"] = global_settings
        if vlans:
            result["vlans"] = vlans
        return result
